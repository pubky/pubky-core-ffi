# Pubky Mobile Python Bindings

Python bindings for the Pubky Mobile SDK.

## Installation

```bash
pip install .
```

## Usage

```python
import json

from pubkycore.pubkycore import generate_secret_key

# generate_secret_key returns [error, payload]. error is "false" on success
# and "true" on failure.
error, payload = generate_secret_key()
if error == "false":
    keypair = json.loads(payload)
    # The payload holds the secret key. Store it securely; never print or log it.
    secret_key = keypair["secret_key"]
    print("Generated a new keypair")
else:
    # Handle the failure without printing the payload.
    print("Key generation failed")
```
