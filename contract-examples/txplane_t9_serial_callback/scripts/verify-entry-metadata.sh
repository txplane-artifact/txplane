#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

check_member() {
    local member="$1" domain="$2" index="$3" entries="$4"
    jq -e --arg member "$member" --argjson domain "$domain" \
        --argjson index "$index" --argjson entries "$entries" '
        [.[0].metadata[] | select((.key | implode) == "txplane.contract-manifest.v1")
            | .value | implode | fromjson] as $records |
        ($records | length) == 1 and
        ($records[0].manifest |
            .member == $member and .domain_id == $domain and .member_index == $index and
            ([.entries | sort_by(.entry_id)[] | [.name, .entry_id]] == $entries) and
            all(.entries[]; .rva_symbol == "__txplane_domain_entry" and
                .parameters == ["u32"] and .returns == ["u32"]))
        ' "modules/$member/out/package.abi" > /dev/null
    printf 'T9_METADATA_PASS member=%s domain=%s index=%s\n' "$member" "$domain" "$index"
}

check_member lending_market 91 0 '[["liquidate",0],["on_liquidation_settled",1],["read_position",2],["withdraw_collateral",3],["borrow",4],["on_liquidation_settled_extra",5],["on_liquidation_settled_wrong_type",6],["liquidate_no_source",7],["on_liquidation_settled_no_source",8]]'
check_member lending_market_peer 91 1 '[["external_probe",0]]'
check_member liquidation_adapter 92 0 '[["execute_sale",0],["probe_callback",1],["execute_sale_wrong_type",2],["execute_sale_no_source",3]]'
check_member liquidation_adapter_alt_contract 92 1 '[["execute_sale_alt",0]]'
check_member liquidation_adapter_alt_domain 93 0 '[["execute_sale_alt",0]]'

# Check fixed cross-domain destinations independently of the source manifests.
for member in lending_market lending_market_peer liquidation_adapter liquidation_adapter_alt_contract liquidation_adapter_alt_domain; do
    case "$member" in
        lending_market) expected='[[0,"self::liquidation_adapter",0],[1,"self::liquidation_adapter_alt_contract",0],[2,"self::liquidation_adapter_alt_domain",0],[3,"self::liquidation_adapter",1],[4,"self::liquidation_adapter",2],[5,"self::liquidation_adapter",3]]' ;;
        lending_market_peer) expected='[]' ;;
        liquidation_adapter) expected='[[0,"self::lending_market",1],[1,"self::lending_market",2],[2,"self::lending_market",3],[3,"self::lending_market",4],[4,"self::lending_market",5],[5,"self::lending_market",6],[6,"self::lending_market",8],[7,"self::lending_market",0],[8,"self::lending_market_peer",0],[9,"self::liquidation_adapter_alt_domain",0]]' ;;
        *) expected='[[0,"self::lending_market",1]]' ;;
    esac
    jq -e --argjson expected "$expected" '
        .[0].metadata[] | select((.key | implode) == "txplane.contract-manifest.v1") |
        .value | implode | fromjson | .manifest.call_imports |
        ([.[] | [.import_id, .target_contract, .target_entry_id]] == $expected) and
        all(.[]; .parameters == ["u32"] and .returns == ["u32"])
        ' "modules/$member/out/package.abi" > /dev/null
done
printf 'T9_METADATA_PASS fixed_call_imports\n'

# H03's ordinary same-domain call is a frozen GroupImport, not KCALL_CALL.
jq -e '
    .[0].metadata[] | select((.key | implode) == "txplane.contract-manifest.v1") |
    .value | implode | fromjson | .manifest.group_imports ==
      [{import_id:0,target_member:"lending_market_peer",group_export_id:0,
        parameters:["u32"],returns:["u32"]}]
    ' modules/lending_market/out/package.abi > /dev/null
jq -e '
    .[0].metadata[] | select((.key | implode) == "txplane.contract-manifest.v1") |
    .value | implode | fromjson | .manifest.group_exports ==
      [{name:"direct_probe",group_export_id:0,
        rva_symbol:"group_lending_market_peer_direct_probe",parameters:["u32"],returns:["u32"]}]
    ' modules/lending_market_peer/out/package.abi > /dev/null
printf 'T9_METADATA_PASS same_domain_group_link\n'

# Position is a real DOMAIN_BOUND object slot, not a guest-claimed Grant ID.
for member in lending_market lending_market_peer liquidation_adapter liquidation_adapter_alt_contract liquidation_adapter_alt_domain; do
    jq -e --arg member "$member" '
        .[0].metadata[] | select((.key|implode)=="txplane.contract-manifest.v1") |
        .value|implode|fromjson|.manifest |
        def slot: [{position:0,direction:"input",policy_id:4294967295,
            source:"domain_bound",bound_state_key:1,object_type_id:59011,layout_ref:1}];
        def ro: [{position:0,direction:"input",policy_id:1,
            source:"sender_provided",bound_state_key:0,object_type_id:59011,layout_ref:1}];
        def settled: slot + [{position:1,direction:"input",policy_id:1,
            source:"sender_provided",bound_state_key:0,object_type_id:59012,layout_ref:1}];
        def settled_extra: settled + [{position:2,direction:"input",policy_id:1,
            source:"sender_provided",bound_state_key:0,object_type_id:59012,layout_ref:1}];
        def wrong_type: slot + [{position:1,direction:"input",policy_id:1,
            source:"sender_provided",bound_state_key:0,object_type_id:59013,layout_ref:1}];
        def amount($pos;$key): [{position:$pos,direction:"input",policy_id:4294967295,
            source:"domain_bound",bound_state_key:$key,object_type_id:59012,layout_ref:1}];
        def other_amount($pos;$key): [{position:$pos,direction:"input",policy_id:4294967295,
            source:"domain_bound",bound_state_key:$key,object_type_id:59013,layout_ref:1}];
        def alt_amount: [{position:0,direction:"input",policy_id:4294967295,
            source:"domain_bound",bound_state_key:2,object_type_id:59015,layout_ref:1}] + amount(1;6);
        def temporary: [{position:0,direction:"input",policy_id:2,
            source:"sender_provided",bound_state_key:0,object_type_id:59014,layout_ref:1}];
        if $member == "lending_market_peer" then
            .bound_objects == [] and all(.entries[]; .object_slots == []) and .call_imports == []
        elif $member == "lending_market" then
            .bound_objects == [{object_id:59001,bound_state_key:1,access:"write"}] and
            all(.entries[]; if .entry_id==0 then .object_slots == slot elif .entry_id==1 then .object_slots==settled elif .entry_id==2 then .object_slots==ro elif .entry_id==5 then .object_slots==settled_extra elif .entry_id==6 then .object_slots==wrong_type elif .entry_id==7 or .entry_id==8 then .object_slots==temporary else .object_slots == [] end) and
            all(.call_imports[]; if .import_id==0 then .object_slots==(ro+amount(1;2)) elif .import_id==1 then .object_slots==amount(0;3) elif .import_id==2 then .object_slots==alt_amount elif .import_id==5 then .object_slots==amount(0;2) elif .import_id==3 then .object_slots==(ro+amount(1;2)+amount(2;4)) elif .import_id==4 then .object_slots==(ro+other_amount(1;5)) else .object_slots==[] end)
        else
            all(.call_imports[]; if .target_contract=="self::liquidation_adapter_alt_domain" then .object_slots==alt_amount elif .target_entry_id == 1 then .object_slots == settled elif .target_entry_id==2 then .object_slots==ro elif .target_entry_id==5 then .object_slots==settled_extra elif .target_entry_id==6 then .object_slots==wrong_type elif .target_entry_id==8 then .object_slots==temporary elif .target_entry_id==0 and .target_contract=="self::lending_market" then .object_slots==slot else .object_slots == [] end) and
            (if $member=="liquidation_adapter" then
                .bound_objects==[{object_id:59002,bound_state_key:2,access:"write"},{object_id:59006,bound_state_key:4,access:"write"},{object_id:59007,bound_state_key:5,access:"write"}] and
                all(.entries[]; if .entry_id==0 then .object_slots==(ro+amount(1;2)) elif .entry_id==1 then .object_slots==(ro+amount(1;2)+amount(2;4)) elif .entry_id==2 then .object_slots==(ro+other_amount(1;5)) elif .entry_id==3 then .object_slots==amount(0;2) else .object_slots==[] end)
             elif $member=="liquidation_adapter_alt_contract" then
                .bound_objects==[{object_id:59003,bound_state_key:3,access:"write"}] and all(.entries[]; .object_slots==amount(0;3))
             else
                .bound_objects==[{object_id:59004,bound_state_key:2,access:"write"},{object_id:59015,bound_state_key:6,access:"read"}] and all(.entries[]; .object_slots==alt_amount)
             end)
        end
    ' "modules/$member/out/package.abi" > /dev/null
done
printf 'T9_METADATA_PASS position_and_settlement_slots\n'

# Independent type-definition/import expectations are fixed before deployment.
# Two values with equal bytes remain different types across defining domains.
python3 -B - <<'PYTYPES'
import json
from pathlib import Path
A='lending_market';B='liquidation_adapter';C='liquidation_adapter_alt_domain'
expected={
 A:([59011,59014],[(59012,B),(59013,B),(59015,C)]),
 'lending_market_peer':([],[]),
 B:([59012,59013],[(59011,A),(59014,A),(59015,C)]),
 'liquidation_adapter_alt_contract':([],[(59011,A),(59012,B)]),
 C:([59015],[(59011,A),(59012,B)]),
}
for member,(definitions,imports) in expected.items():
    abi=json.loads((Path('modules')/member/'out/package.abi').read_text())
    manifests=[json.loads(bytes(record['value']))['manifest']
        for module in abi for record in module['metadata']
        if bytes(record['key'])==b'txplane.contract-manifest.v1']
    assert len(manifests)==1,member
    manifest=manifests[0]
    bound_keys={row['bound_state_key'] for row in manifest.get('bound_objects',[])}
    slot_keys={slot['bound_state_key'] for entry in manifest['entries']
        for slot in entry.get('object_slots',[]) if slot['source']=='domain_bound'}
    assert bound_keys==slot_keys, (member, 'bound objects and declared entry slots differ')
    assert manifest.get('creatable_object_types',[])==definitions,member
    assert manifest.get('object_type_imports',[])==[
        dict(local_type_id=local,defining_contract='self::'+definer,defining_type_id=local)
        for local,definer in imports],member
print('T9_METADATA_PASS defining_member_type_imports')
PYTYPES
