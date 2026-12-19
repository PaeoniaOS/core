#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Offline host test. Arguments: suite binary, direct installer, opt1 controller, short NVMe scratch root."""
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time


def require(value, detail):
    if not value:
        raise RuntimeError(detail)


def serve(listener, state, stage, errors):
    listener.settimeout(0.1)
    try:
        while not state['done']:
            try:
                client, _ = listener.accept()
            except TimeoutError:
                continue
            with client:
                client.settimeout(4)
                stream = client.makefile('rb')
                with stream:
                    line = stream.readline()
                    if line.startswith(b'THAW '):
                        client.sendall(state['ack'])
                        continue
                    headers = {}
                    while (part := stream.readline().strip()):
                        name, value = part.split(b':', 1)
                        headers[name.lower()] = value.strip()
                    request = json.loads(stream.read(int(headers[b'content-length'])))
                    if b'/ContainerService/List ' in line:
                        reply = dict(cc=0, containers=[dict(id='rgm_hmos_cid', name='rgm_hmos',
                                     status=state['status'], pid=5120)])
                    else:
                        require(b'/ContainerService/Exec ' in line, 'unexpected request')
                        argv = request['argv']
                        apk = stage / Path(argv[-2]).name
                        out = stage / Path(argv[-1]).name
                        require(apk.stat().st_size == int(argv[-3]) == state['size'], 'stream size mismatch')
                        require(out.is_file() and out.name.startswith('dijun_out_'), 'missing capture file')
                        out.write_text('Success\n')
                        reply = dict(cc=0, exit_code=0)
                    body = json.dumps(reply, separators=(',', ':')).encode()
                    client.sendall(b'HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: %d\r\n\r\n' % len(body) + body)
    except Exception as exc:
        errors.append(str(exc))


def exercise(suite, direct, ctl, root):
    apk, stage, work, installed, sock, freezer = [root / x for x in ('test.apk', 's', 'w', 'r', 'i', 'f')]
    for path in (stage, work, installed):
        path.mkdir()
    size = 32 * 1024**2
    subprocess.run([suite, '--fixture', apk, str(size)], check=True)
    state = dict(done=False, status=3, size=size, ack=b'OK THAWED\n')
    errors, threads = [], []
    for path in (sock, freezer):
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        listener.bind(str(path))
        listener.listen(4)
        thread = threading.Thread(target=serve, args=(listener, state, stage, errors), daemon=True)
        threads.append((thread, listener))
        thread.start()
    try:
        for case in ('thaw', 'lease', 'absent', 'record_warning', 'stopped', 'cancel', 'kill', 'denied', 'concurrent'):
            state['status'] = 1 if case == 'stopped' else 3
            if case == 'lease':
                state['ack'] = b'{"ok":true,"lease_acquired":true}\n'
            args = [direct, '--in', apk, '--work-root', work, '--opt1-pkg-ctl', ctl,
                    '--isulad-sock', sock, '--freezer-sock', freezer if case in ('thaw', 'lease') else root/'none',
                    '--installed-dir', apk if case == 'record_warning' else installed, '--stage-dir', stage]
            interrupted = case in ('cancel', 'kill', 'denied', 'concurrent')
            other = stage/'dijun_direct_999_123_456_789.apk'
            if case == 'concurrent':
                other.write_bytes(b'unrelated')
            observed = 0
            with subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as child:
                try:
                    if interrupted:
                        limit = time.monotonic() + 12
                        while time.monotonic() < limit and child.poll() is None:
                            for partial in stage.glob('dijun_direct_*_' + str(child.pid) + '_*_*.apk'):
                                try:
                                    observed = partial.stat().st_size
                                except FileNotFoundError:
                                    continue
                                if 0 < observed < size:
                                    pid = int(partial.name.split('_')[2])
                                    require(pid > 1 and os.getpgid(pid) == pid, 'invalid child pid')
                                    if case == 'denied':
                                        stage.chmod(0o555)
                                    os.kill(pid, signal.SIGTERM if case == 'cancel' else signal.SIGKILL)
                                    break
                            if 0 < observed < size:
                                break
                            time.sleep(0.0005)
                        require(0 < observed < size, 'missed partial staging')
                    out, err = child.communicate(timeout=20)
                finally:
                    stage.chmod(0o755)
            msg = out + err
            require(not errors and 'Sanitizer' not in msg and 'runtime error:' not in msg, (errors, msg))
            rc = child.returncode
            if interrupted:
                require(rc == 1 and 'INSTALL_ERR' in msg and 'INSTALL_OK' not in msg, msg)
                if case == 'cancel':
                    require('INSTALL_CANCELLED' in msg and 'cleaned=1' in msg, msg)
                else:
                    require('cleaned=0 warnings=1' in msg and 'cleanupError' in msg, msg)
            elif case == 'stopped':
                require(rc == 4 and 'CONTAINER_NOT_RUNNING' in msg, msg)
            else:
                require(rc == 0 and 'INSTALL_OK' in msg and 'pms=1' in msg and 'cleaned=1' in msg, msg)
                require('unfrozen=%d' % (case in ('thaw', 'lease')) in msg, msg)
                require('freezer_lease=%d' % (case == 'lease') in msg, msg)
                require('rec_written=%d' % (case != 'record_warning') in msg, msg)
                require('warnings=%d' % (case == 'record_warning') in msg, msg)
            if case == 'concurrent':
                require(other.read_bytes() == b'unrelated', 'unrelated file removed')
                other.unlink()
            residuals = len(list(stage.iterdir()))
            if case == 'denied':
                require(residuals == 1 and 'child_unlink_rc=-13' in msg, msg)
                next(stage.iterdir()).unlink()
            require(not any(work.iterdir()) and not any(stage.iterdir()), 'staging residue')
            print(f'PASS case={case} rc={rc} partial={observed} parent=0 child={residuals}' +
                  (' cleanupError=EACCES fixture_reclaimed=1' if case == 'denied' else ''), flush=True)

        # P1-22 Round 4: Semantic receipt consistency E2E counterexamples (real binary + mock controller)
        small_apk = root / 'small.apk'
        subprocess.run([suite, '--fixture', small_apk, '65536'], check=True)
        bad_receipts = [
            ('contradictory_code', '{"ok":true,"action":"install","package":"com.b1.e2estream","pmsInstalled":true,"code":-13,"stagingCleaned":true}'),
            ('wrong_package', '{"ok":true,"action":"install","package":"com.other.app","pmsInstalled":true,"stagingCleaned":true}'),
            ('wrong_action', '{"ok":true,"action":"uninstall","package":"com.b1.e2estream","pmsInstalled":true,"stagingCleaned":true}'),
        ]
        for bname, payload in bad_receipts:
            mock_ctl = root / f'mock_ctl_{bname}.sh'
            mock_ctl.write_text(f"#!/bin/sh\ncat >/dev/null\nprintf '%s\\n' '{payload}'\nexit 0\n", encoding='utf-8')
            mock_ctl.chmod(0o755)
            res = subprocess.run(
                [direct, '--in', small_apk, '--work-root', work, '--opt1-pkg-ctl', mock_ctl,
                 '--isulad-sock', sock, '--freezer-sock', root / 'none',
                 '--installed-dir', installed, '--stage-dir', stage],
                capture_output=True, text=True, timeout=15
            )
            bmsg = res.stdout + res.stderr
            require('Sanitizer' not in bmsg and 'runtime error:' not in bmsg, (bname, bmsg))
            require(res.returncode == 1 and 'INSTALL_ERR' in bmsg and 'INSTALL_OK' not in bmsg and
                    'cleaned=0 warnings=1' in bmsg and 'semantic consistency' in bmsg,
                    (bname, res.returncode, bmsg))
            require(not any(work.iterdir()) and not any(stage.iterdir()), (bname, 'staging residue'))
            print(f'PASS case={bname} rc={res.returncode} cleaned=0 warnings=1 parent=0 child=0', flush=True)
    finally:
        state['done'] = True
        for thread, listener in threads:
            thread.join(timeout=5)
            listener.close()
            require(not thread.is_alive(), 'server did not exit')
        require(not errors, errors)


if __name__ == '__main__':
    suite, direct, ctl, scratch = map(lambda arg: Path(arg).resolve(), sys.argv[1:])
    with tempfile.TemporaryDirectory(dir=scratch, prefix='e2e_') as tmp:
        exercise(suite, direct, ctl, Path(tmp))
