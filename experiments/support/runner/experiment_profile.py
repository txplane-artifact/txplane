"""CLI names and stable protocol identifiers stored in native experiment evidence."""


def public_profile(name):
    return "full" if name == "paper" else name


def protocol_profile(name):
    return "paper" if name == "full" else name
