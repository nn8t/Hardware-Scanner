# Changelog

## v2.1 (2026-12-15)
- **Fixed:** after opening a deep scan from the menu, every line of the deep report ended with stray menu text.
- Reports are now named `Hardware-Report-<date>.txt` and `Hardware-Deep-<part>-<date>.txt`.
- New name: **nn8t Hardware Scanner** (was "System Scanner"). Start it with `Start-Hardware-Scanner.bat`.
- Faster start: the intro animation was removed.

## v2.0
- Full system scan with findings and a live monitor.
- Deep scan (DNA mode) for CPU, RAM, GPU, monitor, SSD, motherboard, network, USB and any device.
- Decoded PCI config space for every PCI device.
