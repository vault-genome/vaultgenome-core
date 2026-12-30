#!/bin/sh
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Runs on a VM of the kit: prints the report of its chip. Azure's paravisor
# keeps it in the vTPM, inside the HCL report at the NV index 0x1400001, 32
# bytes in. The image has no tpm2-tools, so TPM2_NV_Read, with the empty
# password of the owner, goes to the TPM as bytes.
exec python3 - <<'PY'
import base64, struct

TPM2_NV_READ, OWNER, INDEX, PASSWORD = 0x14E, 0x40000001, 0x1400001, 0x40000009
HEADER, REPORT = 32, 1184
got = b""
with open("/dev/tpmrm0", "r+b", buffering=0) as tpm:
    while len(got) < HEADER + REPORT:
        auth = struct.pack(">IHBH", PASSWORD, 0, 0, 0)
        body = struct.pack(">IIII", TPM2_NV_READ, OWNER, INDEX, len(auth)) + auth
        body += struct.pack(">HH", min(700, HEADER + REPORT - len(got)), len(got))
        tpm.write(struct.pack(">HI", 0x8002, 6 + len(body)) + body)
        answer = tpm.read(4096)
        code = struct.unpack(">I", answer[6:10])[0]
        if code:
            raise SystemExit("TPM2_NV_Read: 0x%x" % code)
        got += answer[16:16 + struct.unpack(">H", answer[14:16])[0]]
if got[:4] != b"HCLA":
    raise SystemExit("not an HCL report")
print("REPORT=" + base64.b64encode(got[HEADER:]).decode())
PY
