"""Fixture for the tests that exercise the executor on a mixed plan (delay units then series). The real units of this series are in topup.json."""
import roster
FIXTURE=[dict(unit='D-%02d'%k,kind='delay') for k in range(1,21)]+[dict(unit='C-%02d'%i,kind='series',concurrency=c) for i,c in enumerate((10,50,10,50,10,50,10,50,10,50),1)]
def install():
    roster.topup=lambda:FIXTURE
