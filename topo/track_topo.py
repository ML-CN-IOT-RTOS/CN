import time
from mininet.cli import CLI
from mininet.log import setLogLevel
from mininet.topo import Topo
from topo.netbuild import build_net

VICTIM_IP = '10.0.0.100'

class Track2Topo(Topo):
    """
    Tree topology for Track 2:
      - s1: Core switch
      - s2: Victim server  -> v1 (10.0.0.100)
      - s3: Normal clients -> c1..c4 (10.0.0.1 - 10.0.0.4)
      - s4: Attackers      -> a1..a3 (10.0.0.11 - 10.0.0.13)
    """
    def build(self):
        s1 = self.addSwitch('s1')
        s2 = self.addSwitch('s2')
        s3 = self.addSwitch('s3')
        s4 = self.addSwitch('s4')

        link_opts = dict(bw=100, delay='2ms')
        self.addLink(s1, s2, **link_opts)
        self.addLink(s1, s3, **link_opts)
        self.addLink(s1, s4, **link_opts)

        v1 = self.addHost('v1', ip=f'{VICTIM_IP}/24', mac='00:00:00:00:00:64')
        self.addLink(v1, s2, **link_opts)

        for i in range(1, 5):
            c = self.addHost(f'c{i}', ip=f'10.0.0.{i}/24', mac=f'00:00:00:00:00:0{i}')
            self.addLink(c, s3, **link_opts)

        for i in range(1, 4):
            a = self.addHost(f'a{i}', ip=f'10.0.0.{10 + i}/24', mac=f'00:00:00:00:00:1{i}')
            self.addLink(a, s4, **link_opts)


def prime_hosts(net):
    """Trigger one ARP from every host so proxy ARP learns all locations."""
    v1 = net.get('v1')
    v1.cmd('ping -c 1 -W 1 10.0.0.1 > /dev/null 2>&1')
    for h in net.hosts:
        if h.name != 'v1':
            h.cmd(f'ping -c 1 -W 1 {VICTIM_IP} > /dev/null 2>&1')


if __name__ == '__main__':
    setLogLevel('info')
    net = build_net(Track2Topo())
    net.start()
    print("Waiting 3s for LLDP topology discovery...")
    time.sleep(3)
    prime_hosts(net)
    print("\n=== Track 2 Topology Ready ===")
    print("Victim:    v1 (10.0.0.100) on s2")
    print("Normals:   c1-c4 (10.0.0.1 - 10.0.0.4) on s3")
    print("Attackers: a1-a3 (10.0.0.11 - 10.0.0.13) on s4\n")
    CLI(net)
    net.stop()
