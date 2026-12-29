# Captures the tests verify

Files of runs on real hardware that the unit tests read: attestation reports and
quotes with their certificates, receipts a chip signed, signed policies and stop
lists, a machine's identity, an authority's audit log.

Each is a file of [vault-genome/evidence](https://github.com/vault-genome/evidence),
byte for byte and under the same name: `<kit>/<run>/<file>` here is
`runs/<kit>/<run>/<file>` there, where the rest of the run stands.

`SHA256SUMS` names every file. `TestCaptures_AreWhatTheirListNames` holds the
folder to it, and the differential workflow holds it to the records. To add a
file, copy it from the records under its name and write the list again:

```sh
cd test/captures
find . -type f ! -name README.md ! -name SHA256SUMS | sed 's|^\./||' | LC_ALL=C sort | xargs shasum -a 256 > SHA256SUMS
```
