# Digital Document Verification System
Python, Flask, SQLite, SHA-256.

## Run
    pip install -r requirements.txt
    python app.py
Open http://127.0.0.1:5000. The admin password is printed in the terminal on the first run only.
(To choose your own, set ADMIN_PASSWORD before the first run. To reset, delete documents.db.)

## Flow
Admin registers a file -> its hash is saved -> anyone uploads the file to check it.
Same hash: Genuine. Different or unknown: Not verified. Cancelled by admin: Revoked.
