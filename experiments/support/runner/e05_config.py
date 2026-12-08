"""Independent KDCF V1 / KDC2 configuration decoder for frozen E05 evidence."""
import hashlib
import struct


# Stable V1 wire manifest: kcall.family=6. This word is independent of the
# kernel-module ABI (1.5) and is checked by both portable artifact oracles.
KCALL_REQUIREMENT = (1 << 16) | 6


def require(condition, message):
    if not condition:
        raise ValueError(message)


TABLES = ("policy_modules", "scheduled_updates", "function_modules", "function_kcalls",
          "kcall_security", "security_modules", "system_hooks", "error_codes")
SIZES = (16, 72, 24, 8, 12, 20, 12, 12)


def decode(encoded, height=0):
    raw = bytes.fromhex(encoded)
    require(256 <= len(raw) <= 65536 and raw[:4] in (b"KDCF", b"KDC2"), "invalid KDCF/KDC2 magic/size")
    words = struct.unpack_from("<9I", raw)
    v2 = raw[:4] == b"KDC2"
    require(words[1:4] == (2 if v2 else 1, 256, len(raw)) and words[4] == words[8] == 0
            and not any(raw[244 if v2 else 228:256]), "invalid KDCF/KDC2 header")
    result = {"version": words[5] | words[6] << 32, "trace_level": words[7],
              "base_kernel": struct.unpack_from("<QQ", raw, 36), "sha256": hashlib.sha256(raw).hexdigest()}
    end = 256
    tables = (*zip(TABLES, SIZES), *((('core_services', 8),) if v2 else ()))
    for index, (name, size) in enumerate(tables):
        offset, count, capacity, entry_size = struct.unpack_from("<4I", raw, 100+16*index)
        if not capacity:
            require((offset,count,entry_size)==(0,0,0), "invalid empty table")
            result[name] = []
            continue
        require(count <= capacity and entry_size == size and offset >= end and offset % 4 == 0
                and offset+capacity*size <= len(raw), "invalid config table bounds")
        require(not any(raw[end:offset]) and not any(raw[offset+count*size:offset+capacity*size]),
                "nonzero config padding")
        result[name] = [struct.unpack_from("<"+"I"*(size//4),raw,offset+i*size) for i in range(count)]
        end = offset+capacity*size
    require(not any(raw[end:]), "nonzero trailing config bytes")
    result.setdefault('core_services', [])
    schedules = []
    for words in result["scheduled_updates"]:
        schedules.append({"height":words[0] | words[1]<<32,
            "kernel":(words[2] | words[3]<<32,words[4] | words[5]<<32),
            "slices":dict(zip(TABLES[2:], zip(words[6::2],words[7::2])))})
    require([r["height"] for r in schedules] == sorted({r["height"] for r in schedules}), "schedule order/duplicates")
    result["schedules"] = schedules
    for table in TABLES[2:]:
        deferred = set()
        active_deferred = set()
        for row in schedules:
            first,count = row["slices"][table]
            require(first+count <= len(result[table]), "scheduled slice out of bounds")
            indexes = set(range(first,first+count))
            require(not indexes & deferred, "overlapping scheduled slices")
            deferred |= indexes
            if row["height"] <= height: active_deferred |= indexes
        active = (set(range(len(result[table]))) - deferred) | active_deferred
        result["active_"+table] = [row for i,row in enumerate(result[table]) if i in active]
    result["active_kernel"] = result["base_kernel"]
    for row in schedules:
        if row["height"] <= height and row["kernel"] != (0,0): result["active_kernel"] = row["kernel"]
    return result


def state(value):
    height = value["height"]
    root = decode(value["root_hex"],height)
    active = decode(value["active_config_hex"],height)
    require(root["sha256"] == value["root_sha256"] and active["sha256"] == value["active_config_sha256"],
            "configuration bytes/digest mismatch")
    require(all(root["active_"+table]==active["active_"+table] for table in TABLES[2:])
            and root["active_kernel"]==active["active_kernel"]
            and root['core_services']==active['core_services'],"frozen profile differs from governed history at height")
    return root, active
