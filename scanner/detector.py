"""Loads a trained AgentShield detector and scores texts.

Usage:
    score = load_detector("models/agentshield-detector-v2")
    score(["some email body", "another"])  ->  [0.02, 0.97]   (probability of injection)
"""
import torch
from transformers import AutoTokenizer, AutoModelForSequenceClassification


def load_detector(model_dir, max_len=256):
    device = "mps" if torch.backends.mps.is_available() else "cpu"
    tokenizer = AutoTokenizer.from_pretrained(model_dir)
    model = AutoModelForSequenceClassification.from_pretrained(model_dir).to(device).eval()

    @torch.no_grad()
    def score(texts):
        enc = tokenizer(list(texts), truncation=True, max_length=max_len, padding=True,
                        return_tensors="pt").to(device)
        return torch.softmax(model(**enc).logits, dim=-1)[:, 1].cpu().tolist()

    return score
