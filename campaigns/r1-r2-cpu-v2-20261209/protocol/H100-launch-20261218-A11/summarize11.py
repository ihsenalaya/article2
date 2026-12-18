"""Generate per-Pod counts from redacted terminal records without pooling cohorts."""
import json,csv,io,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
RESULT=HERE.parents[1]/'experiments'/'HCPU'/HERE.name

def csv_report(export):
    stream=io.StringIO(newline='')
    wr=csv.writer(stream,lineterminator='\n')
    wr.writerow(['trial','engine','host_pid','leaf','generation','reports','live','signatures','valid',
                 'authorized_and_compliant','authorized','revoked','violations','unknown_loss','drops',
                 'denied_events','sample_sequence','high_water','checkpoint','termination_receipt',
                 'joint_output_check','outputs','clean','stage_exit'])
    for row in export['rows']:
        reports=row['reports']
        checkpoint=row.get('boundary') or {}
        exit_data=row.get('termination') or {}
        witness=row.get('output_witness') or {}
        wr.writerow([row['id'],row['engine'],row['pid'],row['leaf'],row['generation'],len(reports),
           sum(t['verified_live'] for t in reports),sum(t['verification']['signature_verified'] for t in reports),
           sum(t['valid'] for t in reports),sum(t['compliant'] for t in reports),
           sum(t['authorization']=='authorized' for t in reports),sum(t['authorization']=='revoked' for t in reports),
           sum(t['conformance']=='violation' for t in reports),sum(t['loss_unknown'] for t in reports),
           sum(t['dropped'] for t in reports),len(row['denied']),exit_data.get('sample_sequence'),
           checkpoint.get('high_water'),checkpoint.get('sequence'),exit_data.get('receipt'),
           witness.get('corroborated'),len((row.get('result') or {}).get('labels',[])),row['cleanup'],row['command_status']])
    return stream.getvalue().encode('ascii')

if __name__=='__main__':
    data=csv_report(json.loads((RESULT/'events.json').read_bytes()))
    sys.stdout.buffer.write(data)
