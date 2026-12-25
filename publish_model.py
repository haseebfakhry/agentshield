"""Publish the AgentShield v5 detector to the Hugging Face Hub.

Log in first (one time):  hf auth login
Then run:                 python publish_model.py
"""
import os
import shutil
import tempfile

from huggingface_hub import HfApi

MODEL_DIR = "models/agentshield-detector-v5"
REPO_NAME = "agentshield-detector"

api = HfApi()
user = api.whoami()["name"]
repo_id = f"{user}/{REPO_NAME}"
print("Publishing to:", repo_id)

api.create_repo(repo_id, repo_type="model", exist_ok=True)

# Copy the model to a temporary folder and add the model card as README.md
with tempfile.TemporaryDirectory() as tmp:
    staging = os.path.join(tmp, REPO_NAME)
    shutil.copytree(MODEL_DIR, staging)
    card = open("MODEL_CARD.md").read().replace("{REPO_ID}", repo_id)
    with open(os.path.join(staging, "README.md"), "w") as f:
        f.write(card)
    api.upload_folder(folder_path=staging, repo_id=repo_id, repo_type="model",
                      commit_message="Upload AgentShield detector v5")

print(f"Done: https://huggingface.co/{repo_id}")
