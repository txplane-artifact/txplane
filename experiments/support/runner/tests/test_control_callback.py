"""Predicate mutation tests only; synthetic traces are never execution evidence."""
from copy import deepcopy
from pathlib import Path
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from control_closeout import callback_attempts, repeated_callback_evidence
from slot_geometry import SLOT_SPAN


def fixture(accepted=False, extra_ancestor=False):
    contracts=[dict(id=i,name=name,entry_ids=[0],call_binding_first=first)
               for i,(name,first) in enumerate((('root',0),('a',2),('b',3),('extra',4)))]
    bindings=[dict(contract=target,entry=0) for target in (1,3,2,1,1)]
    events=[]
    def event(kind,**fields):
        row=dict(kind=kind,transaction=10,sequence=len(events)+1)
        row.update(fields)
        events.append(row)
    def context(depth):
        return dict(view=3+depth,generation=2+depth,owner=depth)
    def install(depth,call=0):
        event('ContextInstalled',mode='User',pc=depth*SLOT_SPAN+32,call=call,**context(depth))
    def request(depth,call,selector=None):
        row=context(depth)
        row['owner']=None  # UserToKernel is observed after Kernel mode entry.
        event('UserToKernel',mode='Kernel',call=call,request_selector=selector,**row)
    install(0)
    depth=0
    for selector in ([1,0,0] if extra_ancestor else [0,0]):
        request(depth,1,selector)
        depth+=1
        install(depth)
    request(depth,1,0)  # b -> a, while a is still an active ancestor.
    if accepted:
        depth+=1
        install(depth)
        while depth:
            request(depth,2)
            depth-=1
            install(depth,1)
        request(0,2)
    event('Reclaimed')
    return dict(receipt=dict(transaction=10,status='Committed' if accepted else 'Rejected(InvalidEffect)'),
                observations=dict(input=dict(contracts=contracts,call_bindings=bindings,root_entry=0),vm=events))


class CallbackEvidenceTests(unittest.TestCase):
    def test_binds_real_context_identity_and_matching_ancestor_chain(self):
        selected,removed=fixture(),fixture(True)
        proof=repeated_callback_evidence(selected,removed)
        self.assertEqual(proof['ancestors'],[('root',0),('a',0),('b',0)])
        self.assertEqual(proof['caller_context'],dict(view=5,generation=4,owner=2))
        accepted=callback_attempts(removed)[-1]
        self.assertEqual(accepted['child_context'],dict(view=6,generation=5,owner=3))
        self.assertTrue(accepted['entered'])

    def test_rejects_cross_transaction_reordered_or_wrong_generation_events(self):
        original=fixture(True)
        for mutation in ('transaction','order','request-generation','install-generation',
                         'owner','pc','mode','request-owner'):
            bad=deepcopy(original)
            events=bad['observations']['vm']
            if mutation=='transaction':events[2]['transaction']=11
            elif mutation=='order':events[2]['sequence']=events[1]['sequence']
            elif mutation=='request-generation':events[3]['generation']+=1
            elif mutation=='install-generation':events[2]['generation']+=1
            elif mutation=='owner':events[2]['owner']=0
            elif mutation=='pc':events[2]['pc']=32
            elif mutation=='mode':events[2]['mode']='Kernel'
            else:events[3]['owner']=1
            with self.subTest(mutation=mutation),self.assertRaises(ValueError):
                callback_attempts(bad)

    def test_rejects_return_from_wrong_frame_and_missing_parent_resume(self):
        original=fixture(True)
        for mutation in ('wrong-view','wrong-generation','missing-resume','wrong-resume-owner'):
            bad=deepcopy(original)
            events=bad['observations']['vm']
            index=next(i for i,e in enumerate(events) if e['kind']=='UserToKernel' and e['call']==2)
            if mutation=='wrong-view':events[index]['view']-=1
            elif mutation=='wrong-generation':events[index]['generation']-=1
            elif mutation=='missing-resume':del events[index+1]
            else:events[index+1]['owner']=3
            with self.subTest(mutation=mutation),self.assertRaises(ValueError):
                callback_attempts(bad)

    def test_same_callback_names_do_not_hide_a_different_ancestor_path(self):
        selected,removed=fixture(),fixture(True,extra_ancestor=True)
        first,last=callback_attempts(selected)[-1],callback_attempts(removed)[-1]
        self.assertEqual((first['source_contract'],first['target_name'],first['target_entry']),
                         (last['source_contract'],last['target_name'],last['target_entry']))
        self.assertNotEqual(first['ancestors'],last['ancestors'])
        with self.assertRaisesRegex(ValueError,'same repeated callback'):
            repeated_callback_evidence(selected,removed)

    def test_missing_entered_or_root_return_is_not_an_accepted_callback(self):
        bad=fixture()
        bad['receipt']['status']='Committed'
        with self.assertRaises(ValueError):
            repeated_callback_evidence(fixture(),bad)
        bad=fixture(True)
        bad['observations']['vm'].pop(-2)
        with self.assertRaisesRegex(ValueError,'root RETURN'):
            callback_attempts(bad)


if __name__=='__main__':
    unittest.main()
