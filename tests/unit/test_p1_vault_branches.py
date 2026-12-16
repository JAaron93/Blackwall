"""High-value branch coverage for ``blackwall.security.vault``.

Targets the still-uncovered success and failure paths of EncryptedLocalStore,
LocalVault, JITCredentialManager and the process-wide singleton accessors.
All credentials used here are clearly synthetic and filesystem state is confined
to pytest's ``tmp_path`` fixture.
"""

import time
from pathlib import Path

import pytest

from blackwall.security import vault as vault_module
from blackwall.security.vault import (
    EncryptedLocalStore,
    JITCredentialManager,
    LocalVault,
    get_global_credential_manager,
    get_global_vault,
)

SYNTHETIC_SECRET = "BW_SYNTHETIC_TEST_SECRET"
SYNTHETIC_KEY = "BW_SYNTHETIC_TEST_MASTER_KEY"


@pytest.fixture
def store(tmp_path):
    return EncryptedLocalStore(str(tmp_path / "secrets.enc"), SYNTHETIC_KEY)


@pytest.fixture
def vault(tmp_path):
    return LocalVault(
        filepath=str(tmp_path / "secrets.enc"), master_key=SYNTHETIC_KEY
    )


@pytest.fixture
def credential_manager(vault):
    return JITCredentialManager(vault, token_ttl=60)


@pytest.fixture
def reset_globals(monkeypatch):
    """Isolate the module-level singletons and provide a synthetic env key."""
    monkeypatch.setattr(vault_module, "_global_vault", None)
    monkeypatch.setattr(vault_module, "_global_credential_manager", None)
    monkeypatch.setenv("BLACKWALL_VAULT_KEY", SYNTHETIC_KEY)
    return vault_module


# --- EncryptedLocalStore.load -------------------------------------------------


def test_load_returns_empty_dict_for_missing_file(tmp_path):
    store = EncryptedLocalStore(str(tmp_path / "never-created.enc"), SYNTHETIC_KEY)
    assert store.load() == {}


def test_load_returns_empty_dict_for_empty_file(tmp_path):
    vault_file = tmp_path / "empty.enc"
    vault_file.write_bytes(b"")
    store = EncryptedLocalStore(str(vault_file), SYNTHETIC_KEY)
    assert store.load() == {}


@pytest.mark.parametrize(
    "payload",
    [
        {"api_key": SYNTHETIC_SECRET},
        {"api_key": SYNTHETIC_SECRET, "db_password": "BW_SYNTHETIC_TEST_PW"},
        {},
    ],
)
def test_load_roundtrip_after_save(store, payload):
    store.save(payload)
    assert store.load() == payload


@pytest.mark.parametrize(
    "corrupted",
    [b"definitely-not-a-fernet-token", b"\x80\x00\xffgarbage==", b"a" * 64],
)
def test_load_corrupted_ciphertext_fails_closed(store, corrupted):
    with open(store.filepath, "wb") as handle:
        handle.write(corrupted)
    with pytest.raises(ValueError, match="Vault decryption failed"):
        store.load()


def test_load_valid_ciphertext_with_invalid_json_fails_closed(store):
    with open(store.filepath, "wb") as handle:
        handle.write(store.cipher.encrypt(b"{this is not json"))
    with pytest.raises(ValueError, match="Vault decryption failed"):
        store.load()


def test_load_with_wrong_key_fails_closed(store):
    store.save({"api_key": SYNTHETIC_SECRET})
    wrong_store = EncryptedLocalStore(store.filepath, "BW_SYNTHETIC_WRONG_KEY")
    with pytest.raises(ValueError, match="Vault decryption failed"):
        wrong_store.load()


# --- EncryptedLocalStore.save -------------------------------------------------


def test_save_creates_missing_parent_directories(tmp_path):
    vault_file = tmp_path / "nested" / "deeper" / "secrets.enc"
    store = EncryptedLocalStore(str(vault_file), SYNTHETIC_KEY)
    store.save({"api_key": SYNTHETIC_SECRET})
    assert vault_file.is_file()
    assert store.load() == {"api_key": SYNTHETIC_SECRET}


def test_save_cleans_up_temp_file_when_replace_fails(store, monkeypatch):
    store.save({"api_key": "BW_SYNTHETIC_ORIGINAL"})
    original_bytes = Path(store.filepath).read_bytes()

    def fail_replace(*_args, **_kwargs):
        raise OSError("simulated replace failure")

    with monkeypatch.context() as patcher:
        patcher.setattr(vault_module.os, "replace", fail_replace)
        with pytest.raises(OSError, match="simulated replace failure"):
            store.save({"api_key": "BW_SYNTHETIC_REPLACEMENT"})

    assert not list(Path(store.filepath).parent.glob("*.tmp"))
    assert Path(store.filepath).read_bytes() == original_bytes


def test_save_tolerates_unlink_failure_during_cleanup(store, monkeypatch):
    def fail_replace(*_args, **_kwargs):
        raise OSError("simulated replace failure")

    def fail_unlink(*_args, **_kwargs):
        raise OSError("simulated unlink failure")

    with monkeypatch.context() as patcher:
        patcher.setattr(vault_module.os, "replace", fail_replace)
        patcher.setattr(vault_module.os, "unlink", fail_unlink)
        # The original replace error must surface even if cleanup also fails.
        with pytest.raises(OSError, match="simulated replace failure"):
            store.save({"api_key": SYNTHETIC_SECRET})


def test_save_skips_cleanup_when_temp_file_already_gone(store, monkeypatch):
    real_exists = vault_module.os.path.exists

    def exists_without_temp(path):
        if str(path).endswith(".tmp"):
            return False
        return real_exists(path)

    def fail_replace(*_args, **_kwargs):
        raise OSError("simulated replace failure")

    with monkeypatch.context() as patcher:
        patcher.setattr(vault_module.os.path, "exists", exists_without_temp)
        patcher.setattr(vault_module.os, "replace", fail_replace)
        with pytest.raises(OSError, match="simulated replace failure"):
            store.save({"api_key": SYNTHETIC_SECRET})


# --- LocalVault ---------------------------------------------------------------


def test_local_vault_requires_key(monkeypatch):
    monkeypatch.delenv("BLACKWALL_VAULT_KEY", raising=False)
    with pytest.raises(ValueError, match="Vault key must be provided"):
        LocalVault(filepath="unused.enc")


def test_local_vault_reads_key_from_environment(monkeypatch, tmp_path):
    monkeypatch.setenv("BLACKWALL_VAULT_KEY", SYNTHETIC_KEY)
    vault = LocalVault(filepath=str(tmp_path / "secrets.enc"))
    vault.set_secret("api_key", SYNTHETIC_SECRET)
    assert vault.get_secret("api_key") == SYNTHETIC_SECRET


def test_set_and_get_secret_roundtrip(vault):
    vault.set_secret("api_key", SYNTHETIC_SECRET)
    assert vault.get_secret("api_key") == SYNTHETIC_SECRET
    assert vault.store.load() == {"api_key": SYNTHETIC_SECRET}

    vault.set_secret("api_key", "BW_SYNTHETIC_ROTATED")
    assert vault.get_secret("api_key") == "BW_SYNTHETIC_ROTATED"


@pytest.mark.parametrize(
    "reference",
    ["missing", "vault://missing", "vault://secrets/missing"],
)
def test_get_secret_missing_reference_raises_keyerror(vault, reference):
    vault.set_secret("api_key", SYNTHETIC_SECRET)
    with pytest.raises(KeyError, match="Secret not found in vault"):
        vault.get_secret(reference)


@pytest.mark.parametrize(
    "reference", ["api_key", "vault://api_key", "vault://secrets/api_key"]
)
def test_get_secret_accepts_vault_uri_forms(vault, reference):
    vault.set_secret("api_key", SYNTHETIC_SECRET)
    assert vault.get_secret(reference) == SYNTHETIC_SECRET


def test_get_secret_with_wrong_key_fails_closed(vault):
    vault.set_secret("api_key", SYNTHETIC_SECRET)
    wrong_vault = LocalVault(
        filepath=vault.store.filepath, master_key="BW_SYNTHETIC_WRONG_KEY"
    )
    with pytest.raises(ValueError, match="Vault decryption failed"):
        wrong_vault.get_secret("api_key")


# --- JITCredentialManager -----------------------------------------------------


def test_create_scoped_token_records_metadata_and_is_unique(credential_manager):
    first = credential_manager.create_scoped_token("api_key", "read")
    second = credential_manager.create_scoped_token("api_key", "read")

    assert first != second
    assert first.startswith("tmp_read_")
    info = credential_manager._active_tokens[first]
    assert info["reference"] == "api_key"
    assert info["scope"] == "read"
    assert isinstance(info["created_at"], float)
    assert len(credential_manager._active_tokens) == 2


def test_resolve_token_returns_current_secret(credential_manager, vault):
    vault.set_secret("api_key", SYNTHETIC_SECRET)
    token = credential_manager.create_scoped_token("api_key", "read")
    assert credential_manager.resolve_token(token) == SYNTHETIC_SECRET

    vault.set_secret("api_key", "BW_SYNTHETIC_ROTATED")
    assert credential_manager.resolve_token(token) == "BW_SYNTHETIC_ROTATED"


@pytest.mark.parametrize("token", ["tmp_read_unknown", "", "not-a-token"])
def test_resolve_unknown_token_raises(credential_manager, token):
    with pytest.raises(ValueError, match="Invalid or expired temporary token"):
        credential_manager.resolve_token(token)


def test_resolve_expired_token_raises_and_purges_it(credential_manager):
    token = credential_manager.create_scoped_token("api_key", "read")
    credential_manager._active_tokens[token]["created_at"] = (
        time.time() - credential_manager.token_ttl - 1
    )
    with pytest.raises(ValueError, match="Invalid or expired temporary token"):
        credential_manager.resolve_token(token)
    assert token not in credential_manager._active_tokens


def test_resolve_token_propagates_missing_secret(credential_manager):
    token = credential_manager.create_scoped_token("never_stored", "read")
    with pytest.raises(KeyError, match="Secret not found in vault"):
        credential_manager.resolve_token(token)


def test_revoke_token_is_effective_and_idempotent(credential_manager):
    token = credential_manager.create_scoped_token("api_key", "read")
    credential_manager.revoke_token(token)
    assert token not in credential_manager._active_tokens
    with pytest.raises(ValueError, match="Invalid or expired temporary token"):
        credential_manager.resolve_token(token)

    # Revoking an already-revoked token must remain a safe no-op.
    credential_manager.revoke_token(token)


def test_revoke_unknown_token_is_noop(credential_manager):
    credential_manager.revoke_token("tmp_read_never_issued")
    assert credential_manager._active_tokens == {}


# --- Singleton accessors ------------------------------------------------------


def test_get_global_vault_is_singleton(reset_globals):
    first = get_global_vault()
    second = get_global_vault()
    assert first is second
    assert isinstance(first, LocalVault)
    assert vault_module._global_vault is first


def test_get_global_credential_manager_is_singleton(reset_globals):
    first = get_global_credential_manager()
    second = get_global_credential_manager()
    assert first is second
    assert isinstance(first, JITCredentialManager)
    assert first.vault is get_global_vault()
    assert vault_module._global_credential_manager is first


def test_singletons_rebuild_after_reset(reset_globals):
    original_vault = get_global_vault()
    original_manager = get_global_credential_manager()
    reset_globals._global_vault = None
    reset_globals._global_credential_manager = None

    new_vault = get_global_vault()
    new_manager = get_global_credential_manager()
    assert new_vault is not original_vault
    assert new_manager is not original_manager
    assert new_manager.vault is new_vault
