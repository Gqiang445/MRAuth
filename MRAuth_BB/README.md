# bb-selective-disclosed_sim

Simulation of selective-disclosure authentication based on multi-message Boneh-Boyen credentials.

## Flow
- setup: `setup` and `ikeygen`
- agent registration: `register_agent` and `verify_agent_entry`
- credential issuance: `issue_credential` and `verify_credential`
- selective disclosure auth: `make_challenge`, `prove_selective_disclosure`, `verify_selective_disclosure`

## Run
```bash
python demo.py
pytest -q
```
