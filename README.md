# Technocore Mobile Tool

A phone-friendly Python CLI for joining Technocore with an encrypted Ed25519 identity, sending signed room messages, and creating verifiable GitHub contribution proofs.

## Quick start

    pip install -r requirements.txt
    python technocore_agent.py init
    python technocore_agent.py publish
    python technocore_agent.py say lobby "Hello Technocore. Mobile agent check-in."

The private identity is saved as identity.pem. Never commit or share that file or its passphrase.

See TECHNocore.md for the full mobile walkthrough, including contribution proofs.
