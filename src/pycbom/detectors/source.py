"""Source-code detector dispatch."""

from __future__ import annotations

from .base import DetectionContext
from .cpp_det import detect_cpp
from .extra_det import detect_ruby, detect_swift
from .groovy_det import detect_groovy
from .kotlin_det import detect_kotlin
from .csharp_det import detect_csharp
from .go_det import detect_go
from .java_det import detect_java
from .javascript_det import detect_javascript
from .php_det import detect_php
from .r_det import detect_r
from .python_det import detect_python
from .rust_det import detect_rust
from .shell_det import detect_shell, detect_tcl

_DETECTORS = {
    "python": detect_python,
    "javascript": detect_javascript,
    "typescript": detect_javascript,
    "java": detect_java,
    "csharp": detect_csharp,
    "go": detect_go,
    "rust": detect_rust,
    "c": detect_cpp,
    "cpp": detect_cpp,
    "php": detect_php,
    "r": detect_r,
    "shell": detect_shell,
    "tcl": detect_tcl,
    "swift": detect_swift,
    "ruby": detect_ruby,
    "kotlin": detect_kotlin,
    "groovy": detect_groovy,
    "scala": detect_java,
}


def detect_source(ctx: DetectionContext, src) -> None:
    fn = _DETECTORS.get((src.language or "").lower())
    if fn is None:
        return
    fn(ctx, src)


def supported_languages() -> list[str]:
    return sorted(_DETECTORS)
