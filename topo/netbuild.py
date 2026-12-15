from functools import partial
from mininet.link import TCLink
from mininet.net import Mininet
from mininet.node import OVSSwitch, RemoteController
CONTROLLER_IP = '127.0.0.1'
CONTROLLER_PORT = 6653
def build_net(topo):
    net = Mininet(
        topo=topo,
        controller=None,
        link=TCLink,
        switch=partial(OVSSwitch, protocols='OpenFlow13')
        )
    net.addController(
        'c0',
        controller=RemoteController,
        ip=CONTROLLER_IP,
        port=CONTROLLER_PORT,
    )
    return net
