"""Offline acceptance exercise. Uses isolated temporary state and synthetic addresses."""
from pathlib import Path
import base64
import os
import tempfile
from unittest.mock import patch

from sensor.edge import create
from sensor.monitor import panel


def run():
    with tempfile.TemporaryDirectory() as d:
        password=os.urandom(32).hex().encode()
        Path(d+'/key').write_bytes(os.urandom(32))
        Path(d+'/pass').write_bytes(password)
        config=dict(AIIR_DB=d+'/journal',AIIR_KEY_FILE=d+'/key',AIIR_PANEL_FILE=d+'/pass',
                    AIIR_HOST='portal.example.test')
        with patch.dict(os.environ,config,clear=True),patch('sensor.monitor.threading.Thread.start'):
            edge=create()
            edge.emit.forward=lambda e: None
            try:
                import time
                def hit(path,method='GET',peer='192.0.2.1'):
                    return edge.request(peer,edge.host,method,path,int(time.time()))[1]
                hit('/')
                hit('/login')
                link=hit('/api/session')['access_url']
                hit(link,peer='192.0.2.2')
                for _ in range(16):
                    link=hit(link)['next']
                hit('/signin','POST')
                headers={'HTTP_AUTHORIZATION':'Basic '+base64.b64encode(b'analyst:'+password).decode()}
                page=panel()(headers,lambda *args:None)[0].decode()
                if '16 / 16' not in page or 'Cross-IP uses<b>1' not in page:
                    raise RuntimeError('Incomplete exercise')
                return page
            finally:
                edge.emit.db.close()


if __name__=='__main__':
    print(run().replace('<meta http-equiv=refresh content=15>','').replace('AIIR / PRIVATE OPERATIONS','AIIR / SYNTHETIC EXERCISE').replace('Refresh 15 s','Offline snapshot').replace('href="?case=', 'href="#case='))
