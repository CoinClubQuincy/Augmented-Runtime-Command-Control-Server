"""Pure routing policy for NetRunner. Does not execute or authorize commands."""
from dataclasses import dataclass
from enum import Enum


class Mode(Enum):
    OFFLINE = "offline"
    LAN = "lan"
    REMOTE = "remote"


class Route(Enum):
    LOCAL = "local"
    ARC_LAN = "arc_lan"
    ARC_TAILNET = "arc_tailnet"
    UNAVAILABLE = "unavailable"
    APPROVAL_REQUIRED = "approval_required"


@dataclass(frozen=True)
class Capability:
    local: bool = False
    arc: bool = False
    consequential: bool = False


@dataclass(frozen=True)
class Connectivity:
    # These must come from authenticated endpoint checks, not model assertions.
    lan_verified: bool = False
    tailnet_verified: bool = False


def select_route(capability: Capability, mode: Mode, connectivity: Connectivity) -> Route:
    """Select an execution host; consequential actions require separate review."""
    if not isinstance(mode, Mode):
        return Route.UNAVAILABLE
    if capability.local:
        return Route.APPROVAL_REQUIRED if capability.consequential else Route.LOCAL
    if not capability.arc or mode is Mode.OFFLINE:
        return Route.UNAVAILABLE
    if connectivity.lan_verified:
        route = Route.ARC_LAN
    elif mode is Mode.REMOTE and connectivity.tailnet_verified:
        route = Route.ARC_TAILNET
    else:
        return Route.UNAVAILABLE
    return Route.APPROVAL_REQUIRED if capability.consequential else route
