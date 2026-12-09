"""Parse XML config files without DTD processing.

Android config files never need a DOCTYPE. Refusing one up front avoids
entity expansion and external entity surprises regardless of the expat
version on the machine running the check.
"""
import xml.etree.ElementTree as ET


class UnsafeXML(ValueError):
    pass


def parse_xml(data: bytes) -> ET.Element:
    if b"<!DOCTYPE" in data.upper() or b"<!ENTITY" in data.upper():
        raise UnsafeXML("DOCTYPE or ENTITY declarations are not allowed")
    return ET.fromstring(data)
