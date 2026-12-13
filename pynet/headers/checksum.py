"""Internet checksum helper shared by the tunnel header modules."""
import struct


def internet_checksum(data: bytes) -> int:
    """Compute the standard Internet Checksum (RFC 1071) over data."""
    if len(data) % 2 == 1:
        data += b'\x00'
    csum = sum(struct.unpack(f'!{len(data)//2}H', data))
    while (csum >> 16):
        csum = (csum & 0xFFFF) + (csum >> 16)
    return ~csum & 0xFFFF
