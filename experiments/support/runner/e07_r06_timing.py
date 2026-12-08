"""The existing G5 Instant bracket calibration, outside transaction windows."""
from pathlib import Path
import statistics
import e07_r06_build as build
from e05_experiment import read, require, write
from e07_build import sha

SOURCE='''use std::{hint::black_box, time::Instant};
fn main() {
    let mut samples = Vec::new();
    for _ in 0..128 { let start = Instant::now(); samples.push(start.elapsed().as_nanos()); }
    black_box(&samples);
    println!("{samples:?}");
}
'''


def prepare(directory):
    directory=Path(directory);directory.mkdir()
    from txplane_build_cache.components import preflight
    report=preflight(build.ROOT);rustc=report['toolchains']['host']['rustc']
    (directory/'clock.rs').write_text(SOURCE)
    build.command(directory,'build',[rustc['path'],'--edition=2024','-O',directory/'clock.rs','-o',directory/'clock'])
    write(directory/'manifest.json',dict(source_sha256=sha(directory/'clock.rs'),driver_sha256=sha(directory/'clock'),rustc=rustc))


def execute(directory,side,cpu):
    record=read(directory/'manifest.json')
    require(sha(directory/'clock')==record['driver_sha256'],'clock artifact changed')
    build.command(side,'clock',['taskset','-c',str(cpu),directory/'clock'])


def verify(side,services):
    values=read(side/'clock.stdout')
    require(len(values)==128 and all(type(v)==int and v>=0 for v in values),'clock population invalid')
    require(services and all(type(v)==int and v>0 for v in services),'service interval invalid')
    fraction=statistics.median(values)/min(services)
    require(fraction<=.01,'timer bracket exceeds one percent of the shortest steady service')
    return dict(samples=128,median_bracket_ns=statistics.median(values),maximum_service_fraction=fraction,status='PASS')
