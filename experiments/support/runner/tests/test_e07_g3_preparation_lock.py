import tempfile,threading,unittest,fcntl
from pathlib import Path
from e07_g3_providers import serialized_preparation


class PreparationLockTests(unittest.TestCase):
    def test_whole_prepare_serializes_and_releases_on_exception(self):
        with tempfile.TemporaryDirectory() as directory:
            first_entered=threading.Event();second_entered=threading.Event();release=threading.Event();errors=[]
            @serialized_preparation(directory)
            def prepare(first):
                if first:
                    first_entered.set()
                    if not release.wait(2):raise RuntimeError('test timeout')
                    raise ValueError('deliberate failed prepare')
                second_entered.set()
            def worker(first):
                try:prepare(first)
                except ValueError:pass
                except BaseException as error:errors.append(error)
            a=threading.Thread(target=worker,args=(True,));b=threading.Thread(target=worker,args=(False,))
            a.start();self.assertTrue(first_entered.wait(2));b.start()
            try:self.assertFalse(second_entered.wait(.05))
            finally:release.set();a.join(2);b.join(2)
            self.assertFalse(a.is_alive() or b.is_alive());self.assertFalse(errors);self.assertTrue(second_entered.is_set())
            path=Path(directory)/'experiments/results/compiler-cache/e07-g3.prepare.lock'
            with path.open('a') as stream:fcntl.flock(stream.fileno(),fcntl.LOCK_EX|fcntl.LOCK_NB)
            self.assertFalse(path.with_name('e07-g3-native.publish.lock').exists())

if __name__=='__main__':unittest.main()
