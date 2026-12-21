#!/bin/bash -xe

apt update
apt upgrade -y
apt install -y software-properties-common sudo curl vim

# From https://mise.jdx.dev/installing-mise.html#apt
apt install -y extrepo
extrepo enable mise
apt update
apt install -y mise

echo 'eval "$(mise activate bash)"' >> /home/ubuntu/.bashrc
chown ubuntu:ubuntu /home/ubuntu/.bashrc

# sudo -u ubuntu -i bash -c 'cd /workspace && curl -fsSL https://openspec.dev/cli/install.sh | sh'

# sudo -u ubuntu -i bash -c 'cd /workspace && openspec completion install'

# sudo -u ubuntu -i bash -c 'cd /workspace/tools/vm && mise install'
