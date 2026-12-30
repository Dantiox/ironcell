# Public-only encryption test fixture

`bacula-test-public.gpg` is the pre-existing public OpenPGP certificate
from Fedora's installed `distribution-gpg-keys` package:
`/usr/share/distribution-gpg-keys/bacula/Bacula-4096-Distribution-Verification-key.asc`,
decoded from ASCII armor into its original binary public packet stream.
SHA-256: `d0834beadf74f4d85f1218d80e96d3a9543f043e59ef1ef1a0453d7d5ae4d8a7`.

It contains one public primary key, public signatures/UID, and an existing
public encryption subkey. No key was created, imported or decrypted for
these tests. It is included only to exercise real encryption of dummy test
data without access to any private key. **Never use this recipient for
actual user backups.** The CLI does not offer a default recipient.
