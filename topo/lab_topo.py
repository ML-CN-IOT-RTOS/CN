from mininet.cli import CLI
from mininet.log import setLogLevel
from mininet.topo import Topo
from topo.netbuild import build_net
SW_LINKS = [(1, 2), (2, 3), (1, 4), (2, 5), (3, 6), (4, 5), (5, 6)]
class LabTopo(Topo):
    def build(self):
        switches = [self.addSwitch('s%d' % i) for i in range(1, 7)]
        hosts = [self.addHost('h%d' % i) for i in range(1, 7)]
        for h, s in zip(hosts, switches):
            self.addLink(h, s)
        for a, b in SW_LINKS:
            self.addLink(switches[a-1], switches[b-1], bw=100, delay='2ms')
if __name__ == '__main__':
    setLogLevel('info')
    net = build_net(LabTopo())
    net.start()
    CLI(net)
    net.stop()
