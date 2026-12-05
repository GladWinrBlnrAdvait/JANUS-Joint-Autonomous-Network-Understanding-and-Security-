"""Optional progress callback: lets a UI watch a run live. Never allowed to break the pipeline."""


def emit(progress, event: str, **data) -> None:
    if progress is None:
        return
    try:
        progress(event, **data)
    except Exception:          # a broken observer must not affect the analysis
        pass
