#!/usr/bin/env bash
# Rebuild the MambaShield lab memory sample: an isolated Debian 13 VM (no network)
# running the harmless MambaShield simulator, captured with QEMU pmemsave.
# Needs: qemu-system-x86, qemu-utils, cloud-image-utils, golang (for dwarf2json), xz, sudo.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; REPO="$(cd "$HERE/../.." && pwd)"
WORK="${WORK:-$PWD/mambalab}"; mkdir -p "$WORK"; cd "$WORK"
KVER=6.12.118+deb13-cloud-amd64   # must match the cloud image's kernel (see its .json manifest)

curl -sSLO https://cloud.debian.org/images/cloud/trixie/latest/debian-13-genericcloud-amd64.qcow2
curl -sSLO "https://security.debian.org/debian-security/pool/updates/main/l/linux/linux-image-${KVER}-dbg_${KVER%%+*}-1_amd64.deb"

# 1) Volatility symbols (ISF) for the guest kernel
[ -d dwarf2json ] || git clone -q --depth 1 https://github.com/volatilityfoundation/dwarf2json
(cd dwarf2json && go build)
mkdir -p dbg && dpkg-deb -x linux-image-${KVER}-dbg_*.deb dbg
./dwarf2json/dwarf2json linux --elf dbg/usr/lib/debug/boot/vmlinux-${KVER} | xz -T0 > debian13-${KVER}.json.xz

# 2) cloud-init: copy the MambaShield package in and start the simulator + a benign control script
tar czf ms.tgz -C "$REPO" mambashield
cat > user-data <<UD
#cloud-config
hostname: mambalab
password: labonly-$(openssl rand -hex 6)
chpasswd: { expire: false }
write_files:
  - path: /opt/ms.tgz
    encoding: b64
    content: $(base64 -w0 ms.tgz)
  - path: /opt/control_script.py
    content: |
      import time
      time.sleep(100000)
runcmd:
  - [sh, -c, "mkdir -p /opt/ms && tar xzf /opt/ms.tgz -C /opt/ms"]
  - [sh, -c, "cd /opt/ms && nohup python3 -m mambashield simulate --seconds 100000 >/var/log/mamba-sim.log 2>&1 &"]
  - [sh, -c, "nohup python3 /opt/control_script.py >/dev/null 2>&1 &"]
  - [sh, -c, "sleep 5; echo LAB-READY > /dev/ttyS0"]
UD
printf 'instance-id: mambalab-1\nlocal-hostname: mambalab\n' > meta-data
cloud-localds seed.img user-data meta-data
qemu-img create -q -f qcow2 -b debian-13-genericcloud-amd64.qcow2 -F qcow2 lab.qcow2 4G

# 3) boot with NO network. la57=off: Volatility's Intel layer expects 4-level paging.
sudo qemu-system-x86_64 -accel tcg,thread=multi -m 1024 -smp 2 -cpu max,la57=off -nic none \
  -drive file=lab.qcow2,if=virtio -drive file=seed.img,if=virtio,format=raw \
  -qmp unix:/tmp/mambalab-qmp.sock,server,nowait -serial file:serial.log -display none -daemonize
until sudo grep -aq LAB-READY serial.log 2>/dev/null; do sleep 10; done

# 4) capture physical memory (VM paused during the copy)
sudo python3 "$HERE/qmp.py" stop "pmemsave:{\"val\":0,\"size\":1073741824,\"filename\":\"$WORK/mambalab-debian13-sim.raw\"}" cont
sudo chown "$USER" mambalab-debian13-sim.raw
echo "Image: $WORK/mambalab-debian13-sim.raw   Symbols: $WORK/debian13-${KVER}.json.xz (put under <symbols>/linux/)"
