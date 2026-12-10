from src.ingestion.schema import NormalizedLog

UA_PREFIX_LEN = 100


def build_content_text_from_fields(
    path: str = "",
    query: str = "",
    content: str = "",
    user_agent: str = "",
) -> str:
    """Join the request fields fed to TF-IDF. Train and serve must use this."""
    parts = [path or ""]
    if query:
        parts.append(query)
    if content:
        parts.append(content)
    if user_agent:
        parts.append(user_agent[:UA_PREFIX_LEN])
    return " ".join(parts)


def build_content_text(log: NormalizedLog) -> str:
    """Construct the content representation fed to TF-IDF at inference."""
    return build_content_text_from_fields(
        path=log.path or "",
        query=log.query_string or "",
        content=log.content or "",
        user_agent=log.user_agent or "",
    )


def build_content_text_from_record(record: dict) -> str:
    """Same representation as `build_content_text`, from a JSONL dict."""
    return build_content_text_from_fields(
        path=str(record.get("path") or ""),
        query=str(record.get("query") or record.get("query_string") or ""),
        content=str(record.get("content") or ""),
        user_agent=str(record.get("user_agent") or ""),
    )
