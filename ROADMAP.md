# Roadmap

What comes next, and what waits for hardware. Nothing here is a promise with a
date. What is done is in [CHANGELOG.md](CHANGELOG.md) and measured in
[VERIFIABLE-CLAIMS.md](VERIFIABLE-CLAIMS.md); what is missing today is in
[KNOWN_ISSUES.md](KNOWN_ISSUES.md).

## Next

- **A fleet through worse days.** Two servers lost one right after the other,
  two custodians lost at once, links cut between clouds, a server that joins
  while the ring runs, sealed states cleared from the disks by the servers
  themselves, and a larger model on GPUs.
- **The console, for a whole day of work.** A pass handed out by the deploy
  button, the update of a server as a signed order on the page, a second
  person's approval for a stop and a move, sign-in through a company's identity
  provider, and applications signed for macOS and Windows.
- **More kinds of primary server.** A model that is sealed while it runs on an
  Intel TDX machine or on a confidential GPU.
- **Exactness of larger models across processors.** The integer door is measured
  at 0.5 and 7 billion parameters; 32 billion is next.
- **Two confidential GPUs in one evidence.**
- **AWS Nitro Enclaves further.** A signed image pinned by its signer, a Graviton
  parent, a second region, and the gate inside the enclave.

## Waits for hardware

- **Intel SGX.** The verifiers are not written.
- **70 billion parameters.** In bfloat16 the model does not fit one confidential
  H100 of 94 GB.

## Not planned

- **A model made from a recipe alone.** A genome carries the sealed fine-tune;
  the recipe replays it and invents nothing.
- **Byte-identical floating-point inference on different processors.** The bytes
  part at the first transformer block. The integer door is the answer to that.
