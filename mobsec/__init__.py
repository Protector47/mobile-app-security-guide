"""Static checks for mobile app security configuration files you own.

Reads AndroidManifest.xml, Android network security config XML and iOS
Info.plist files and reports risky settings. Standard library only.
Each rule maps to a control ID in controls/controls.yaml.
"""

__version__ = "0.1.0"
