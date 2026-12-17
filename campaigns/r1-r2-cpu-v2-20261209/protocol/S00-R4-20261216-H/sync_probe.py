"""Private, read-only host diagnostic. Store no addresses, account data or NTP packets."""
import csv,os,time,sys
from pathlib import Path
from stability import stamp,NS
def observe(directory,seconds=900):
    marker=Path('/run/systemd/timesync/synchronized')
    end=time.monotonic()+seconds
    previous=None
    with (directory/'sync.csv').open('x') as out:
        wr=csv.writer(out,lineterminator='\n')
        wr.writerow(['utc_ns','boot_ns','mono_ns','raw_ns','bracket_ns','timesync_marker_utc_ns'])
        while time.monotonic()<end:
            before=marker.stat().st_mtime_ns
            row=stamp()
            after=marker.stat().st_mtime_ns
            if before==after:
                wr.writerow(row+(after,))
                if previous!=after:
                    out.flush()
                    os.fsync(out.fileno())
                previous=after
            time.sleep(.1)
if __name__=='__main__':observe(Path(sys.argv[1]))
