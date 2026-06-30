def summarize_policy(text: str) -> dict:
    sentences = [item.strip() for item in text.split("。") if item.strip()]
    return {"sentence_count": len(sentences), "preview": sentences[:3]}

