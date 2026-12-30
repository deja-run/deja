### Fixed

- Ignore iOS system keyboard chrome (`SystemInputAssistantView` prediction bars, keyboard-window `dictation` / `Next keyboard` dock buttons) and UIKit's `Sheet Grabber` in passive UI audits so apps are not flagged for OS-owned controls. (DEJA-144)
