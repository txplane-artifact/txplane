"""G5 document scene identity, derived from actual guest arguments and history."""
from t6_scan import require

SCENES = {1: ("N1", 1, 2), 8: ("N8", 8, 2), 64: ("N64", 64, 2),
          3: ("Depth2", 3, 2), 4: ("Depth4", 3, 4)}


def scene(payload_hex):
    payload = bytes.fromhex(payload_hex)
    require(len(payload) == 4, "G5 scene requires one actual u32 argument")
    argument = int.from_bytes(payload, "little")
    require(argument in SCENES, "unknown G5 guest argument")
    name, n, d = SCENES[argument]
    return dict(scene=name, N=n, D=d, argument=argument,
                name=f"{name} (N={n}, D={d})", slug=f"{name}-N{n}-D{d}")


def validate_scene(step, receipt, history):
    value = scene(step["payload_hex"])
    require(receipt["cross_domain_calls"] == value["N"]
            and len(history) == value["N"] + 1, "scene N differs from actual guest")
    depths = [1]
    for i, row in enumerate(history[1:], 1):
        require(row[0] < i, "invalid scene ancestry")
        depths.append(depths[row[0]] + 1)
    require(max(depths) == value["D"], "scene D differs from actual history")
    expected = list(range(value["N"])) if value["D"] == 4 else [0] * value["N"]
    require([r[0] for r in history[1:]] == expected, "scene topology differs from document")
    return value


def coverage(results):
    covered = {r["scene"]["argument"] for r in results}
    return {key: [scene(arg.to_bytes(4, "little").hex()) for arg in SCENES
                  if (arg in covered) == yes]
            for key, yes in (("covered", True), ("uncovered", False))}


def validate_view_scene(step,receipt,user):
    """Physical fail-stop before Kernel final publication: actual View graph.

    This does not fabricate Kernel FrameIDs or a final FrameHistory record.
    New views push on the live stack; an already seen ancestor is a return.
    Every activation in this workload performs observed private memory work.
    """
    from sensitive_evidence import decode
    value=scene(step['payload_hex']);views=sorted(user['views'],key=lambda v:v['epoch'])
    ids=[v['id'] for v in views];require(len(ids)==value['N']+1==receipt['cross_domain_calls']+1,'View scene N differs')
    require(len(set(ids))==len(ids) and len({v['epoch']for v in views})==len(views),'View identity/epoch reused')
    seen=[];stack=[];parents=[];depth=0
    for row in decode(user):
        view=row[0]
        if stack and stack[-1]==view:continue
        if view not in seen:
            require(view==ids[len(seen)],'activation order differs from real epochs')
            parents.append(seen.index(stack[-1]) if stack else 0xffffffff)
            seen.append(view);stack.append(view);depth=max(depth,len(stack))
        else:
            require(view in stack,'returned View resumed after its activation ended')
            stack=stack[:stack.index(view)+1]
    expected=list(range(value['N'])) if value['D']==4 else [0]*value['N']
    require(seen==ids and parents[0]==0xffffffff and parents[1:]==expected and depth==value['D'],'actual View parent topology/depth differs')
    require(stack==[ids[0]] and user['oog']['view_id']==ids[0] and user['oog']['user'],'OOG did not occur after root resumed')
    return value,parents
