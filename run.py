import uvicorn
import os
import sys

if __name__ == "__main__":
    # Ensure current directory is on python path
    sys.path.insert(0, os.path.abspath(os.path.dirname(__file__)))
    print("==================================================================")
    print("  SECURE DIGITAL DOCUMENT MANAGEMENT SYSTEM (SDDMS)")
    print("  Evidence-Grade Legal Vault & Tamper-Evident Chain of Custody")
    print("==================================================================")
    print("Starting server on http://127.0.0.1:8000 ...")
    uvicorn.run("app.main:app", host="127.0.0.1", port=8000, reload=True)
