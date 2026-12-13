"""Header transformation pipeline for multi-layer encapsulation."""
from typing import Any, Callable, Dict, List, Optional, Tuple

from .etherip import EtherIPHeader, decapsulate_etherip, encapsulate_etherip
from .gre import GREHeader, decapsulate_gre, encapsulate_gre
from .l2tp import L2TPHeader, decapsulate_l2tp, encapsulate_l2tp
from .pppoe import PPPoEHeader, decapsulate_pppoe, encapsulate_pppoe
from .vlan import VlanTag, apply_vlan_tags, strip_vlan_tags


class HeaderPipeline:
    """
    Manages the encapsulation and decapsulation pipeline.
    Encapsulation is applied in order:
    1. Base L2 Ethernet frame from TAP
    2. Optional PPPoE encapsulation (wraps inner IP into PPPoE session)
    3. Optional VLAN tags (802.1Q or 802.1ad Q-in-Q injected into L2)
    4. Optional EtherIP tunnel (wraps entire frame into outer IPv4/EtherIP)
    5. Optional GRE tunnel (wraps entire frame into outer IPv4/GRE)
    6. Optional L2TP tunnel (wraps entire frame into outer IPv4/UDP/L2TP)
    7. Optional arbitrary packet mutator (e.g. for fuzzing / negative tests)
    """
    def __init__(self,
                 vlan_tags: Optional[List[VlanTag]] = None,
                 pppoe: Optional[PPPoEHeader] = None,
                 etherip: Optional[EtherIPHeader] = None,
                 gre: Optional[GREHeader] = None,
                 l2tp: Optional[L2TPHeader] = None,
                 mutator: Optional[Callable[[bytes], bytes]] = None):
        self.vlan_tags = vlan_tags or []
        self.pppoe = pppoe
        self.etherip = etherip
        self.gre = gre
        self.l2tp = l2tp
        self.mutator = mutator

    def encapsulate(self, frame_bytes: bytes) -> bytes:
        """Transform raw L2 frame into wire format for firewall."""
        out = frame_bytes

        # 1. PPPoE
        if self.pppoe is not None:
            out = encapsulate_pppoe(out, session_id=self.pppoe.session_id,
                                    code=self.pppoe.code)

        # 2. VLAN tags
        if self.vlan_tags:
            out = apply_vlan_tags(out, self.vlan_tags)

        # 3. EtherIP tunnel
        if self.etherip is not None:
            out = encapsulate_etherip(out, self.etherip)

        # 4. GRE tunnel
        if self.gre is not None:
            out = encapsulate_gre(out, self.gre)

        # 5. L2TP tunnel
        if self.l2tp is not None:
            out = encapsulate_l2tp(out, self.l2tp)

        # 6. Optional custom mutator
        if self.mutator is not None:
            out = self.mutator(out)

        return out

    def decapsulate(self, wire_bytes: bytes) -> Tuple[dict, bytes]:
        """
        Reverse transform: extracts metadata and returns inner Ethernet frame.
        """
        data = wire_bytes
        meta: Dict[str, Any] = {}

        # 1. L2TP
        if self.l2tp is not None:
            l2tp_hdr, data = decapsulate_l2tp(data)
            meta['l2tp'] = l2tp_hdr

        # 2. GRE
        if self.gre is not None:
            gre_hdr, data = decapsulate_gre(data)
            meta['gre'] = gre_hdr

        # 3. EtherIP
        if self.etherip is not None:
            etherip_hdr, data = decapsulate_etherip(data)
            meta['etherip'] = etherip_hdr

        # 4. VLAN tags
        if self.vlan_tags:
            tags, data = strip_vlan_tags(data)
            meta['vlan_tags'] = tags

        # 5. PPPoE
        if self.pppoe is not None:
            pppoe_hdr, data = decapsulate_pppoe(data)
            meta['pppoe'] = pppoe_hdr

        return meta, data
