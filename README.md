# nn8t Hardware Scanner

Deep, **read-only** PC hardware scanner for Windows 10/11, in a styled terminal interface. It changes nothing on the system.

## Full system scan
CPU, RAM, GPU, displays, storage, the PCIe bus, network, peripherals, firmware, the operating system and sensors. It ends with a list of problems found, such as RAM running below its rated speed, a monitor below its maximum refresh rate, or an SSD on fewer PCIe lanes than it supports. Includes a live monitor for CPU threads, GPU, RAM, disk and network.

## Deep scan (DNA mode)
Pick one part and get everything about it:

| Part | What it reads |
|---|---|
| CPU | decoded CPUID, silicon die, exact cache layout per core type, every thread, microcode, instruction sets |
| RAM | raw SMBIOS records per module: JEDEC maker, serial, voltage, ranks, real latency, PMIC |
| GPU | every nvidia-smi reading, DirectX / WDDM details |
| Monitor | full EDID decode: manufacture date, hidden modes, FreeSync, HDR, HDMI 2.x, color gamut |
| SSD | NVMe identify and SMART read from the drive itself: firmware, DRAM or DRAM-less, wear, written TB, errors, power states |
| Motherboard | raw SMBIOS and ACPI firmware tables: slots, every port and header, TPM, onboard devices |
| Network | every driver setting, including hidden ones, with allowed values |
| USB | descriptors read from the device: real polling rate, link speed, power draw |
| Any device | search by name |

Every part also gets its decoded **PCI config space**, BARs, interrupts, power states, driver file with SHA-256 and signature, device tree and registry.

## How to use
1. Download both `Hardware-Scanner.ps1` and `Start-Hardware-Scanner.bat` into the same folder
2. Double-click `Start-Hardware-Scanner.bat` and accept the administrator prompt
3. Press **Enter** for a full scan, or **D** for a deep scan of one part

Reports are saved as `.txt` files next to the script.

Arabic guide: [README-AR.txt](README-AR.txt)

---

Copyright (c) 2026 nn8t. All rights reserved. See [LICENSE](LICENSE).
