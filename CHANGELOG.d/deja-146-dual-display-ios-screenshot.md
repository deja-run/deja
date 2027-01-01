### Fixed

- Screenshots work on iOS simulators with two displays, such as iPhone Duo, where `simctl` refused to choose one. Déjà
  captures the display that shows the app, or the primary one if it has not read the screen yet. (DEJA-146)
