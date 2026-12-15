# Sample emails (all synthetic)

Every file here was invented for this lab by `python -m phishlab generate-samples`.

- Sender and link domains are reserved names: `example.com`, `.test` and `.invalid` (they can never be registered).
- IP addresses are from the documentation ranges 192.0.2.0/24, 198.51.100.0/24 and 203.0.113.0/24.
- Attachments are harmless placeholders (an HTML page whose form posts to a `.test` address, a zip file with a note in it, a tiny PDF). There is no macro and no malware.
- Every message has an `X-Synthetic-Sample` header and a note at the bottom.
- `manifest.json` says what each sample is meant to be and the verdict I expect.
- `dkim/` holds two messages I signed myself with a throwaway RSA key (the private key was discarded), plus the public key record.
