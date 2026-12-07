# Ceramic 57-bit Watermark Service — Agent Entry Point

Single sources of truth:
- Active package & 36-file hash pin: `deployment_artifacts/wechat_cloudrun/package-manifest.json` (`step114750`, `57bit-crc4-bch5`)
- Service entry & 57-bit codec: `deployment_artifacts/wechat_cloudrun/serve.py`, `decoder_api/app.py`, `decoder_api/codec_business_id_57.py`
- Human docs: `README.md`, `57BIT_RETAINED_STATE.md`, `deployment_artifacts/README.md`

Verify before finishing:
```bash
python -m tools.repo_policy.check --strict-docs
python -m unittest discover -s tests -v
```
When Git LFS model binaries are hydrated locally, also run:
```bash
python deployment_artifacts/wechat_cloudrun/verify_package.py
```

Non-negotiable operational guards:
- Do not train, replace `step114750` weights, or change live Mini Program/CloudRun endpoints without explicit user instruction.
- Keep `serve.py` behind the trusted private WeChat gateway with public and VPC ingress disabled.
- Never commit credentials, tokens, private keys, or user photos; if any file inside `deployment_artifacts/wechat_cloudrun/` changes intentionally, update `package-manifest.json` in the same commit.
