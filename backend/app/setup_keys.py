import os
from .crypto import ROOT, KEY_ROOT

def main():
    folder = KEY_ROOT
    folder.mkdir(parents=True, exist_ok=True)
    marker = ROOT / '.keys-initialized'
    for name in ['master-v1.key', 'signing-v1.key']:
        path = folder / name
        if path.exists():
            continue
        if marker.exists():
            raise RuntimeError('An initialized vault is missing a key. Restore its original key backup.')
        if (ROOT / 'originals').exists() and any((ROOT / 'originals').iterdir()):
            raise RuntimeError('Existing evidence detected. Restore the original keys from backup.')
        with open(path, 'xb') as stream:
            stream.write(os.urandom(32))
        os.chmod(path, 0o600)
    marker.touch(exist_ok=True)
    print('Keys ready. Back up data/keys securely and separately from evidence.')

if __name__ == '__main__':
    main()
