# Reproducible public evidence bundle: Rayls Mainnet (`72957`) and repositories

This directory contains the read-only verification script, sanitized RPC snapshots, and SHA-256 checksums cited in [the repository README](../README.md) and the Medium Deep Answer (*"What is a private EVM blockchain, and who offers one?"*).

No private keys, personal data, or unverified claims are included. Running the verification script reads live public RPC endpoints (`https://mainnet-rpc.rayls.com/`, `https://testnet-rpc.rayls.com/`), the Blockscout API (`https://explorer.rayls.com/api/v2`), and public GitHub commit metadata (`api.github.com/repos/raylsnetwork/...`).

---

## Included files

| File | Description | SHA-256 (Committed Snapshot) |
| :--- | :--- | :--- |
| [`verify_private_evm_evidence.py`](./verify_private_evm_evidence.py) | Standalone Python script that probes `P256VERIFY` (`0x0100`), `RLS` EIP-1967 proxy slots, `Safe` (`0x4167...461a`), public GitHub commit SHAs, and optional `--live-scan` 100-block continuity. | `1527c313025c7c33e1a869bd359970c292bd191a6304606db9a5e4d937d263a4` |
| [`mainnet_100block_telemetry_2026-11-30.json`](./mainnet_100block_telemetry_2026-11-30.json) | Sanitized 100-block consecutive scan (`15,512,055-15,512,154`, 2026-11-30 UTC), chain parameters (`72957`), Blockscout totals, and sample ERC-20 transfer check (`USDr` precompile `0x0400`). | `ee00943936f3b2277b6ad8ed6bd43cf90f5d23342332334e6e0ca97061b7ac48` |
| [`contract_precompile_repo_proof_2026-12-01.json`](./contract_precompile_repo_proof_2026-12-01.json) | Live probe output captured 2026-12-04T12:33:20Z (block `15,774,106`): `P256 0x0100` vs empty `0x0199` gas comparison, `RLS` UUPS implementation/admin slots & `AccessControl` selectors, `Safe v1.4.1` singleton probe, and pinned GitHub commit SHAs. | `26da4b2c7ae1651ff9ba8e7b2470725aaed3e676cc8010e43ea6c10728daeaf9` |
| [`CHECKSUMS.sha256`](./CHECKSUMS.sha256) | SHA-256 manifest covering the script and both JSON snapshots above. | N/A |

---

## How to verify existing snapshots

From inside `evidence/`:

```bash
# Linux / macOS / Git Bash
sha256sum -c CHECKSUMS.sha256
```

```powershell
# PowerShell (Windows)
Get-Content CHECKSUMS.sha256 | ForEach-Object {
  $expected, $file = $_ -split '\s{2,}'
  $actual = (Get-FileHash $file -Algorithm SHA256).Hash.ToLower()
  [PSCustomObject]@{ File = $file; Match = ($actual -eq $expected) }
}
```

---

## How to re-run live checks against Rayls Mainnet (`72957`)

Install dependencies (`requests`, `cryptography`):

```bash
pip install requests cryptography
```

Run contract, precompile, and GitHub commit verification plus a fresh live 100-block consecutive header scan (`parentHash` linkage check):

```bash
python evidence/verify_private_evm_evidence.py --live-scan
```

*Note: running the script refreshes timestamps (`capture_timestamp_utc`) and block tips (`mainnet_tip_at_probe`), writes `evidence/mainnet_100block_telemetry_live_rerun.json`, and updates `CHECKSUMS.sha256` for the newly captured files. What a public RPC probe establishes is public chain `72957` and open-source repo state at capture time; deployed private Rayls Sovereign instances inside licensed institutions are not publicly queryable.*

---

## Quick single-command RPC spot checks (`curl`)

Check `RLS` EIP-1967 implementation slot (`0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc`) on Mainnet `72957`:

```bash
curl -s -X POST https://mainnet-rpc.rayls.com/ \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","method":"eth_getStorageAt","params":["0x07e17E17e17E17e17e17e17E17E17E17E17e17EA","0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc","latest"],"id":1}'
```

Check `USDr` ERC-20 `symbol()` at precompile `0x0400`:

```bash
curl -s -X POST https://mainnet-rpc.rayls.com/ \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","method":"eth_call","params":[{"to":"0x0000000000000000000000000000000000000400","data":"0x95d89b41"},"latest"],"id":1}'
```

For architectural specifications of `Rayls Sovereign` (`Prague` default with `Osaka` disabled in public `Axyl`, Private Networks, Enygma ZK privacy), see the [Rayls Documentation](https://docs.rayls.com/docs/rayls-sovereign-architecture?utm_source=github&utm_medium=community&utm_campaign=the_rail&utm_content=9ytshade).
