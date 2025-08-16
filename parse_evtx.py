import sys
from Evtx.Evtx import Evtx
from xml.etree import ElementTree as ET

NAMESPACE = {"ns": "http://schemas.microsoft.com/win/2004/08/events/event"}

def safe_find_text(xml, path):
    elem = xml.find(path, NAMESPACE)
    return elem.text if elem is not None else "N/A"

def safe_find_attrib(xml, path, attrib):
    elem = xml.find(path, NAMESPACE)
    return elem.attrib.get(attrib, "N/A") if elem is not None else "N/A"

def extract_registry_path(xml):
    for data in xml.findall(".//ns:Data", NAMESPACE):
        name = data.attrib.get("Name", "")
        if name in ["TargetObject", "ObjectName"]:
            return data.text
    return "N/A"

def extract_powershell_command(xml):
    for data in xml.findall(".//ns:Data", NAMESPACE):
        name = data.attrib.get("Name", "")
        if name in ["ScriptBlockText", "CommandLine", "Payload"]:
            return data.text
    return "N/A"

def parse_evtx(file_path):
    try:
        with Evtx(file_path) as evtx_file:
            for record in evtx_file.records():
                xml_str = record.xml()
                try:
                    xml = ET.fromstring(xml_str)
                    event_id = safe_find_text(xml, ".//ns:EventID")
                    timestamp = safe_find_attrib(xml, ".//ns:TimeCreated", "SystemTime")
                    computer = safe_find_text(xml, ".//ns:Computer")
                    provider = safe_find_attrib(xml, ".//ns:Provider", "Name")
                    registry_path = extract_registry_path(xml)
                    powershell_command = extract_powershell_command(xml)

                    print(f"[{timestamp}] EventID: {event_id} | Provider: {provider} | Computer: {computer}")
                    if registry_path != "N/A":
                        print(f"🔑 Registry Path: {registry_path}")
                    if powershell_command != "N/A":
                        print(f"💻 PowerShell Command: {powershell_command}")
                    print()
                except ET.ParseError:
                    print("⚠️ Failed to parse XML for a record.")
    except Exception as e:
        print(f"❌ Error reading EVTX file: {e}")

if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python parse_evtx.py <path_to_evtx_file>")
    else:
        parse_evtx(sys.argv[1])
