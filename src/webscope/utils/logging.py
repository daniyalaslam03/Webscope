import logging
import sys
from pathlib import Path
from rich.logging import RichHandler

def setup_logging(debug: bool = False) -> logging.Logger:
    level = logging.DEBUG if debug else logging.INFO

    logging.basicConfig(
        level=level,
        format="%(message)s",
        datefmt="[%X]",
        handlers=[RichHandler(rich_tracebacks=True, markup=True)]
    )

    logger = logging.getLogger("webscope")
    logger.setLevel(level)
    return logger

def get_webscope_dir() -> Path:
    ws_dir = Path.home() / ".webscope"
    ws_dir.mkdir(parents=True, exist_ok=True)
    return ws_dir
