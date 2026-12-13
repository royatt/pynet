"""Curated EtherType registry: constants, names, and the 802.3 length rule.

Values and descriptions were cross-checked against the IEEE Registration
Authority EtherType list (standards-oui.ieee.org/ethertype/eth.txt, fetched
2026-12-13) and the IANA "IEEE 802 Numbers" registry (ieee-802-numbers.xml,
updated 2024-11-03).  pynet parses a curated subset structurally (mpls, lacp,
lldp, mac_control, llc_snap); every other assigned type travels as opaque
payload inside EthernetFrame, and :func:`ethertype_name` gives it a name.

IEEE 802.3 rule (IANA registry, record 0000-05DC): values <= 1500 (0x05DC)
in the type/length field are LLC length fields, not EtherTypes.
"""
from ..errors import FrameError

# --- Types used by pynet's encapsulations --------------------------------
ETHERTYPE_IPV4 = 0x0800
ETHERTYPE_ARP = 0x0806
ETHERTYPE_VLAN = 0x8100
ETHERTYPE_QINQ = 0x88A8
ETHERTYPE_PPPOE_DISCOVERY = 0x8863
ETHERTYPE_PPPOE_SESSION = 0x8864
ETHERTYPE_IPV6 = 0x86DD

# --- Obscure / infrastructure types (IEEE + IANA registries) -------------
ETHERTYPE_CHAOSNET = 0x0804
ETHERTYPE_WOL = 0x0842            # Wake-on-LAN (IEEE 802.1 registry entry)
ETHERTYPE_TRILL = 0x22F3
ETHERTYPE_TEB = 0x6558            # Transparent Ethernet Bridging
ETHERTYPE_RARP = 0x8035
ETHERTYPE_APPLETALK = 0x809B
ETHERTYPE_APPLETALK_AARP = 0x80F3
ETHERTYPE_IPX = 0x8137
# The IEEE registry lists 0x8137 and 0x8138 identically as IPX; 0x8138 is
# the variant carried on Novell's Ethernet_SNAP frame type.
ETHERTYPE_IPX_SNAP = 0x8138
ETHERTYPE_HIPPI_FP = 0x8180
ETHERTYPE_MAC_CONTROL = 0x8808    # IEEE 802.3 Clause 31
ETHERTYPE_SLOW_PROTOCOLS = 0x8809  # LACP, Marker, OAM (IEEE 802.3 / 802.1AX)
ETHERTYPE_MPLS = 0x8847           # RFC 3032: downstream-assigned label
ETHERTYPE_MPLS_UPSTREAM = 0x8848  # RFC 3032: upstream-assigned label
ETHERTYPE_EAPOL = 0x888E          # IEEE 802.1X (also wrapped in 802.11 data)
ETHERTYPE_AOE = 0x88A2            # ATA over Ethernet (Coraid)
ETHERTYPE_ETHERCAT = 0x88A4       # Beckhoff
ETHERTYPE_LOCAL_EXP_1 = 0x88B5    # IEEE local experimental
ETHERTYPE_LOCAL_EXP_2 = 0x88B6
ETHERTYPE_OUI_EXTENDED = 0x88B7   # OUI extended EtherType
ETHERTYPE_LLDP = 0x88CC           # IEEE 802.1AB
ETHERTYPE_MRP = 0x88E3            # Media Redundancy Protocol (IEC 62439-2)
ETHERTYPE_MACSEC = 0x88E5         # IEEE 802.1AE
ETHERTYPE_MVRP = 0x88F5           # IEEE 802.1Q
ETHERTYPE_MMRP = 0x88F6           # IEEE 802.1Q
ETHERTYPE_PTP = 0x88F7            # IEEE 1588 Precision Time Protocol
ETHERTYPE_CFM = 0x8902            # IEEE 802.1ag Connectivity Fault Management
ETHERTYPE_FCOE = 0x8906           # Fibre Channel over Ethernet
ETHERTYPE_FIP = 0x8914            # FCoE Initialization Protocol
ETHERTYPE_ROCE = 0x8915           # RDMA over Converged Ethernet
ETHERTYPE_TTE = 0x891D            # TTEthernet Protocol Control Frame

# 802.3 length field boundary (IANA registry record "0000-05DC").
_802_3_MAX_LENGTH = 0x05DC

_ETHERTYPE_NAMES = {
    ETHERTYPE_IPV4: 'IPv4',
    ETHERTYPE_ARP: 'Address Resolution Protocol (ARP)',
    ETHERTYPE_CHAOSNET: 'Chaosnet',
    ETHERTYPE_WOL: 'Wake-on-LAN',
    ETHERTYPE_TRILL: 'TRILL',
    ETHERTYPE_TEB: 'Transparent Ethernet Bridging',
    ETHERTYPE_RARP: 'Reverse Address Resolution Protocol (RARP)',
    ETHERTYPE_APPLETALK: 'AppleTalk',
    ETHERTYPE_APPLETALK_AARP: 'AppleTalk AARP',
    ETHERTYPE_IPX: 'Internetwork Packet Exchange (IPX)',
    ETHERTYPE_IPX_SNAP: 'Internetwork Packet Exchange (IPX, SNAP variant)',
    ETHERTYPE_HIPPI_FP: 'HIPPI-FP encapsulation',
    ETHERTYPE_VLAN: 'Customer VLAN tag (C-Tag)',
    ETHERTYPE_QINQ: 'Service VLAN tag (S-Tag)',
    ETHERTYPE_MAC_CONTROL: 'MAC Control (IEEE 802.3)',
    ETHERTYPE_SLOW_PROTOCOLS: 'Slow Protocols (LACP, Marker, OAM)',
    ETHERTYPE_PPPOE_DISCOVERY: 'PPPoE Discovery',
    ETHERTYPE_PPPOE_SESSION: 'PPPoE Session',
    ETHERTYPE_MPLS: 'MPLS label stack (downstream-assigned label)',
    ETHERTYPE_MPLS_UPSTREAM: 'MPLS label stack (upstream-assigned label)',
    ETHERTYPE_IPV6: 'IPv6',
    ETHERTYPE_EAPOL: 'EAPOL (IEEE 802.1X)',
    ETHERTYPE_AOE: 'ATA over Ethernet',
    ETHERTYPE_ETHERCAT: 'EtherCAT',
    ETHERTYPE_LOCAL_EXP_1: 'Local experimental EtherType 1',
    ETHERTYPE_LOCAL_EXP_2: 'Local experimental EtherType 2',
    ETHERTYPE_OUI_EXTENDED: 'OUI extended EtherType',
    ETHERTYPE_LLDP: 'Link Layer Discovery Protocol (LLDP)',
    ETHERTYPE_MRP: 'Media Redundancy Protocol (MRP)',
    ETHERTYPE_MACSEC: 'MAC Security (MACsec, IEEE 802.1AE)',
    ETHERTYPE_MVRP: 'Multiple VLAN Registration Protocol (MVRP)',
    ETHERTYPE_MMRP: 'Multiple MAC Registration Protocol (MMRP)',
    ETHERTYPE_PTP: 'Precision Time Protocol (IEEE 1588)',
    ETHERTYPE_CFM: 'Connectivity Fault Management (CFM) PDU',
    ETHERTYPE_FCOE: 'Fibre Channel over Ethernet (FCoE)',
    ETHERTYPE_FIP: 'FCoE Initialization Protocol (FIP)',
    ETHERTYPE_ROCE: 'RDMA over Converged Ethernet (RoCE)',
    ETHERTYPE_TTE: 'TTEthernet Protocol Control Frame',
}

def ethertype_name(value: int) -> str:
    """Human-readable name for an EtherType (or 802.3 length value)."""
    if value in _ETHERTYPE_NAMES:
        return _ETHERTYPE_NAMES[value]
    if is_802_3_length(value):
        return f'802.3 length field ({value})'
    return f'Unassigned or proprietary (0x{value:04x})'

def is_802_3_length(value: int) -> bool:
    """True if the type/length field value is an IEEE 802.3 LLC length,
    not an EtherType (values <= 1500; RFC 894 / IEEE 802.3)."""
    return value <= _802_3_MAX_LENGTH

def build_wol_magic_packet(mac: bytes) -> bytes:
    """Build the Wake-on-LAN magic packet payload: 6 sync bytes (0xFF)
    followed by the target MAC repeated 16 times (102 bytes total)."""
    if len(mac) != 6:
        raise FrameError(f"WoL magic packet needs a 6-byte MAC, got {len(mac)}")
    return b'\xff' * 6 + mac * 16

__all__ = [
    'ETHERTYPE_IPV4', 'ETHERTYPE_ARP', 'ETHERTYPE_VLAN', 'ETHERTYPE_QINQ',
    'ETHERTYPE_PPPOE_DISCOVERY', 'ETHERTYPE_PPPOE_SESSION', 'ETHERTYPE_IPV6',
    'ETHERTYPE_CHAOSNET', 'ETHERTYPE_WOL', 'ETHERTYPE_TRILL', 'ETHERTYPE_TEB',
    'ETHERTYPE_RARP', 'ETHERTYPE_APPLETALK', 'ETHERTYPE_APPLETALK_AARP',
    'ETHERTYPE_IPX', 'ETHERTYPE_IPX_SNAP', 'ETHERTYPE_HIPPI_FP',
    'ETHERTYPE_MAC_CONTROL', 'ETHERTYPE_SLOW_PROTOCOLS', 'ETHERTYPE_MPLS',
    'ETHERTYPE_MPLS_UPSTREAM', 'ETHERTYPE_EAPOL', 'ETHERTYPE_AOE',
    'ETHERTYPE_ETHERCAT', 'ETHERTYPE_LOCAL_EXP_1', 'ETHERTYPE_LOCAL_EXP_2',
    'ETHERTYPE_OUI_EXTENDED', 'ETHERTYPE_LLDP', 'ETHERTYPE_MRP',
    'ETHERTYPE_MACSEC', 'ETHERTYPE_MVRP', 'ETHERTYPE_MMRP', 'ETHERTYPE_PTP',
    'ETHERTYPE_CFM', 'ETHERTYPE_FCOE', 'ETHERTYPE_FIP', 'ETHERTYPE_ROCE',
    'ETHERTYPE_TTE',
    'ethertype_name', 'is_802_3_length', 'build_wol_magic_packet',
]
