import json
import math
import os
import time
from collections import Counter, defaultdict
import networkx as nx
from webob import Response
from ryu.app.wsgi import ControllerBase, WSGIApplication, route
from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER, set_ev_cls
from ryu.lib import hub
from ryu.ofproto import ether as ether_types
from ryu.lib.packet import arp, ethernet, ipv4, packet
from ryu.ofproto import ofproto_v1_3
from ryu.topology import event as topo_ev
from controller.feature_math import normalized_packet_weighted_entropy

# configuration
VICTIM_IP = '10.0.0.100'         # protected server (R5 target)
POLL_INTERVAL = 5.0              # T: seconds between statistics rounds (C4 allows 2 to 5 s)
REPLY_WAIT = 0.5                 # time allowed for all switches to answer one round
LINK_CAPACITY_BPS = 100.0e6      # 100 Mbps switch-to-switch links (TCLink)
HERE = os.path.dirname(os.path.abspath(__file__))
MODEL_PATH = os.path.join(HERE, 'model.pkl')
SCALER_PATH = os.path.join(HERE, 'scaler.pkl')

DETECTION_ENABLED = True         # master switches; also togglable via POST /config
MITIGATION_ENABLED = True
RATE_LIMIT_PPS = 0               # 0 = hard drop rules; >0 = meter rate limiting (R5 option)
CLEAN_PERIODS_TO_UNBLOCK = 3     # consecutive clean rounds before the block rules are removed
ATTACK_COVERAGE = 0.95           # block the sources that together carry 95% of attack pps
MIN_SOURCE_SHARE = 0.05          # never block a source below 5% of victim traffic (protects normal clients)

ROUTE_PRIORITY = 20              # per-flow routing rules
ROUTE_COOKIE = 0x545241434B320001  # identifies only this application's route entries
MITIGATION_PRIORITY = 100        # drop or meter rules (always win over routing)
FEATURE_NAMES = [
    'packet_rate', 'byte_rate', 'flow_count',
    'packets_per_flow', 'src_ip_entropy', 'paired_flow_ratio'
]

assert REPLY_WAIT < POLL_INTERVAL
app_manager.require_app('ryu.topology.switches')  # C2: LLDP-based discovery


class Track2Controller(app_manager.RyuApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]
    _CONTEXTS = {'wsgi': WSGIApplication}

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.datapaths = {}          # dpid -> datapath object
        self.graph = nx.Graph()      # C2: switch graph, Dijkstra runs over it
        self.adj = {}                # (dpid_a, dpid_b) -> port number on a
        self.peer = {}               # (dpid, port) -> neighbour dpid (switch-facing ports only)
        self.ip_loc = {}             # ip -> (dpid, port): host locations
        self.ip_mac = {}             # ip -> mac
        self.port_prev = {}          # (dpid, port) -> (time, tx_bytes) from the previous round
        self.flow_prev = {}          # (src, dst) -> (time, packets, bytes) from the previous round
        self.link_util = {}          # (dpid_a, dpid_b) -> utilization 0..1
        self.flow_rates = {}         # Current traffic rates for detection
        self.flow_display_cache = {} # Last observed flows for dashboard display
        self.features = {}            # Current-round features used by ML detection
        self.feature_display_cache = {}  # Last observed features retained for dashboard display
        self.round = {'time': None, 'ports': {}, 'flows': {}}  # statistics being collected
        self.round_no = 0            # increments once per finished round
        self.attack = {
            'active': False, 'since': None, 'last': None,
            'confidence': None, 'clean_periods': 0
        }
        self.blocked = {}            # src ip -> {'dpid': ..., 'meter_id': ...} (R5)
        self.next_meter_id = 10
        self.detection_enabled = DETECTION_ENABLED
        self.mitigation_enabled = MITIGATION_ENABLED
        self.rate_limit_pps = RATE_LIMIT_PPS
        self.stats = {'rounds': 0, 'alarm_rounds': 0}  # used by E3 (false-positive rate)
        self.model = None
        self.scaler = None
        self._load_model()
        self.wsgi = kwargs['wsgi']
        self.wsgi.register(Track2REST, {'track2_app': self})
        hub.spawn(self._poll_loop)   # C4: periodic statistics rounds

    # model loading
    def _load_model(self):
        try:
            import joblib
            if os.path.exists(MODEL_PATH) and os.path.exists(SCALER_PATH):
                self.model = joblib.load(MODEL_PATH)
                self.scaler = joblib.load(SCALER_PATH)
                self.logger.info('ML model loaded: %s (%s)', MODEL_PATH,
                                 type(self.model).__name__)
            else:
                self.logger.warning('No model files yet - monitoring only. '
                                    'Run ml/train_models.py and copy the pickles here.')
        except Exception as exc:
            self.logger.error('Could not load model: %s', exc)

    # OpenFlow helpers
    def _add_flow(self, dp, priority, match, actions=None, instructions=None):
        ofproto, parser = dp.ofproto, dp.ofproto_parser
        if instructions is None:
            instructions = []
        if actions:
            instructions = [parser.OFPInstructionActions(
                ofproto.OFPIT_APPLY_ACTIONS, actions)]
        # Routing entries expire after inactivity so stale paths do not persist forever.
        idle_timeout = 30 if priority == ROUTE_PRIORITY else 0
        cookie = ROUTE_COOKIE if priority == ROUTE_PRIORITY else 0
        mod = parser.OFPFlowMod(datapath=dp, priority=priority,
                                match=match, instructions=instructions,
                                idle_timeout=idle_timeout, hard_timeout=0,
                                cookie=cookie)
        dp.send_msg(mod)

    def _packet_out(self, dp, in_port, out_port, data=None, buffer_id=None):
        ofproto, parser = dp.ofproto, dp.ofproto_parser
        actions = [parser.OFPActionOutput(out_port)]
        out = parser.OFPPacketOut(
            datapath=dp,
            buffer_id=buffer_id if buffer_id is not None else ofproto.OFP_NO_BUFFER,
            in_port=in_port, actions=actions, data=data)
        dp.send_msg(out)

    def _path(self, a, b):
        """Dijkstra path between two switches, or None if they are not connected."""
        try:
            return nx.shortest_path(self.graph, a, b)
        except (nx.NetworkXNoPath, nx.NodeNotFound):
            return None

    # switch lifecycle
    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        dp = ev.msg.datapath
        ofproto, parser = dp.ofproto, dp.ofproto_parser
        self.datapaths[dp.id] = dp
        self.graph.add_node(dp.id)
        # table-miss entry (the C1 concept applied in our app): unmatched packets go to the controller
        match = parser.OFPMatch()
        actions = [parser.OFPActionOutput(ofproto.OFPP_CONTROLLER,
                                          ofproto.OFPCML_NO_BUFFER)]
        self._add_flow(dp, 0, match, actions)

    @set_ev_cls(topo_ev.EventSwitchEnter)
    def switch_enter_handler(self, ev):
        dp = ev.switch.dp
        if dp is not None:
            self.datapaths[dp.id] = dp
            self.graph.add_node(dp.id)

    @set_ev_cls(topo_ev.EventSwitchLeave)
    def switch_leave_handler(self, ev):
        dp = ev.switch.dp
        if dp is not None:
            self.datapaths.pop(dp.id, None)
            if self.graph.has_node(dp.id):
                self.graph.remove_node(dp.id)
            for key in [k for k in self.adj if dp.id in k]:
                self.adj.pop(key, None)
            for key in [k for k in self.peer if k[0] == dp.id]:
                self.peer.pop(key, None)

    @set_ev_cls(topo_ev.EventLinkAdd)
    def link_add_handler(self, ev):
        link = ev.link
        a, pa = link.src.dpid, link.src.port_no
        b, pb = link.dst.dpid, link.dst.port_no
        self.graph.add_edge(a, b, weight=1)
        self.adj[(a, b)] = pa
        self.adj[(b, a)] = pb
        self.peer[(a, pa)] = b
        self.peer[(b, pb)] = a

    @set_ev_cls(topo_ev.EventLinkDelete)
    def link_delete_handler(self, ev):
        link = ev.link
        a, pa = link.src.dpid, link.src.port_no
        b, pb = link.dst.dpid, link.dst.port_no
        if self.graph.has_edge(a, b):
            self.graph.remove_edge(a, b)
        self.adj.pop((a, b), None)
        self.adj.pop((b, a), None)
        self.peer.pop((a, pa), None)
        self.peer.pop((b, pb), None)
        # Existing path rules may still point at the failed link. Remove route
        # entries; subsequent packets are re-learned over the updated graph.
        for switch_dp in list(self.datapaths.values()):
            ofp, parser = switch_dp.ofproto, switch_dp.ofproto_parser
            switch_dp.send_msg(parser.OFPFlowMod(
                datapath=switch_dp, table_id=ofp.OFPTT_ALL,
                command=ofp.OFPFC_DELETE, out_port=ofp.OFPP_ANY,
                out_group=ofp.OFPG_ANY, cookie=ROUTE_COOKIE,
                cookie_mask=0xFFFFFFFFFFFFFFFF))
        self.logger.warning('Link down: s%d - s%d; route rules flushed', a, b)

    @set_ev_cls(ofp_event.EventOFPErrorMsg, [CONFIG_DISPATCHER, MAIN_DISPATCHER])
    def openflow_error_handler(self, ev):
        msg = ev.msg
        self.logger.error('OpenFlow error from s%d: type=%s code=%s data=%s',
                          msg.datapath.id, msg.type, msg.code,
                          bytes(msg.data[:64]).hex() if msg.data else '')

    # packet-in
    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def packet_in_handler(self, ev):
        msg = ev.msg
        dp, in_port = msg.datapath, msg.match['in_port']
        pkt = packet.Packet(msg.data)
        eth = pkt.get_protocol(ethernet.ethernet)
        if eth is None or eth.ethertype == ether_types.ETH_TYPE_LLDP:
            return
        if eth.ethertype == ether_types.ETH_TYPE_ARP:
            self._handle_arp(dp, in_port, pkt, eth)
        elif eth.ethertype == ether_types.ETH_TYPE_IP:
            self._handle_ipv4(dp, in_port, pkt, eth, msg)

    # C3: proxy ARP
    def _handle_arp(self, dp, in_port, pkt, eth):
        a = pkt.get_protocol(arp.arp)
        if a is None:
            return
        # learn the sender's location first, even if the request is answered below
        self.ip_loc[a.src_ip] = (dp.id, in_port)
        self.ip_mac[a.src_ip] = a.src_mac
        if a.opcode != arp.ARP_REQUEST:
            return
        if a.dst_ip not in self.ip_loc:
            # Flood only to known host-facing access ports. Inter-switch ports
            # are excluded, so this is loop-free even in the six-switch mesh.
            sent = 0
            for target_dp in list(self.datapaths.values()):
                for port_no, port in list(getattr(target_dp, 'ports', {}).items()):
                    if port_no == target_dp.ofproto.OFPP_LOCAL:
                        continue
                    if (target_dp.id, port_no) in self.peer:
                        continue
                    if target_dp.id == dp.id and port_no == in_port:
                        continue
                    self._packet_out(target_dp, target_dp.ofproto.OFPP_CONTROLLER,
                                     port_no, data=pkt.data)
                    sent += 1
            self.logger.debug('Unknown ARP target %s flooded to %d access ports',
                              a.dst_ip, sent)
            return
        dst_mac = self.ip_mac[a.dst_ip]
        reply = packet.Packet()
        reply.add_protocol(ethernet.ethernet(dst=eth.src, src=dst_mac,
                                             ethertype=ether_types.ETH_TYPE_ARP))
        reply.add_protocol(arp.arp(opcode=arp.ARP_REPLY, src_mac=dst_mac,
                                   src_ip=a.dst_ip, dst_mac=eth.src, dst_ip=a.src_ip))
        reply.serialize()
        # packet-out from the controller itself: in_port must be OFPP_CONTROLLER (OpenFlow 1.3)
        self._packet_out(dp, dp.ofproto.OFPP_CONTROLLER, in_port, data=reply.data)

    # C3: routing
    def _handle_ipv4(self, dp, in_port, pkt, eth, msg):
        ofproto = dp.ofproto
        ip = pkt.get_protocol(ipv4.ipv4)
        if ip is None:
            return
        self.ip_loc[ip.src] = (dp.id, in_port)  # learn the source location
        self.ip_mac[ip.src] = eth.src
        if ip.dst not in self.ip_loc:
            return  # destination not located yet
        dst_sw, dst_port = self.ip_loc[ip.dst]
        path = self._path(dp.id, dst_sw)
        if path is None:
            return
        first_out_port = None
        # Compute all hops, then install from destination-side egress back
        # toward ingress so the first packet never outruns downstream rules.
        hop_rules = []
        for i, sw in enumerate(path):
            out_port = dst_port if i == len(path) - 1 else self.adj.get((sw, path[i + 1]))
            if out_port is None:
                return
            hop = self.datapaths.get(sw)
            if hop is not None:
                hop_rules.append((hop, out_port))
            if i == 0:
                first_out_port = out_port
        for hop, out_port in reversed(hop_rules):
            match = hop.ofproto_parser.OFPMatch(eth_type=ether_types.ETH_TYPE_IP,
                                                ipv4_src=ip.src, ipv4_dst=ip.dst)
            self._add_flow(hop, ROUTE_PRIORITY, match,
                           [hop.ofproto_parser.OFPActionOutput(out_port)])
        if first_out_port is not None:  # forward the first packet itself
            if msg.buffer_id == ofproto.OFP_NO_BUFFER:
                self._packet_out(dp, in_port, first_out_port, data=msg.data)
            else:
                self._packet_out(dp, in_port, first_out_port, buffer_id=msg.buffer_id)

    # C4: polling rounds
    def _poll_loop(self):
        while True:
            start = time.time()
            self.round = {'time': start, 'ports': {}, 'flows': {}}
            for dp in list(self.datapaths.values()):
                parser, ofproto = dp.ofproto_parser, dp.ofproto
                dp.send_msg(parser.OFPPortStatsRequest(dp, 0, ofproto.OFPP_ANY))
                dp.send_msg(parser.OFPFlowStatsRequest(dp))
            hub.sleep(REPLY_WAIT)  # give every switch time to answer
            self._finish_round()
            hub.sleep(max(0.0, POLL_INTERVAL - (time.time() - start)))

    @set_ev_cls(ofp_event.EventOFPPortStatsReply, MAIN_DISPATCHER)
    def port_stats_reply_handler(self, ev):
        if self.round['time'] is None:
            return
        dp = ev.msg.datapath
        for s in ev.msg.body:
            self.round['ports'][(dp.id, s.port_no)] = s.tx_bytes  # counters are cumulative

    @set_ev_cls(ofp_event.EventOFPFlowStatsReply, MAIN_DISPATCHER)
    def flow_stats_reply_handler(self, ev):
        if self.round['time'] is None:
            return
        dp = ev.msg.datapath
        for stat in ev.msg.body:
            if stat.priority not in (ROUTE_PRIORITY, MITIGATION_PRIORITY):
                continue
            src = stat.match.get('ipv4_src')
            dst = stat.match.get('ipv4_dst')
            if src is None or dst is None:
                continue
            # Count each source/destination pair exactly once: at the source
            # host's ingress switch. Transit-switch counters are not additive.
            location = self.ip_loc.get(src)
            if location is None or location[0] != dp.id:
                continue
            if stat.priority == ROUTE_PRIORITY and src in self.blocked:
                continue  # ingress mitigation rule supersedes the route rule
            key = (src, dst)
            # There can be only one authoritative matching entry at ingress.
            self.round['flows'][key] = (stat.packet_count, stat.byte_count)

    def _finish_round(self):
        now = self.round['time']
        if now is None:
            return
        self._update_link_util(now)
        self._update_flow_rates(now)
        self.round_no += 1
        self._update_features(now)
        self.round = {'time': None, 'ports': {}, 'flows': {}}  # ignore late replies

    def _update_link_util(self, now):
        util = {}
        for key, tx in self.round['ports'].items():
            prev = self.port_prev.get(key)
            self.port_prev[key] = (now, tx)
            neighbour = self.peer.get(key)
            if prev is None or neighbour is None or now - prev[0] <= 0:
                continue  # host-facing port, or first sample
            rate_bps = max(0, tx - prev[1]) * 8.0 / (now - prev[0])
            a, b = sorted((key[0], neighbour))
            util[(a, b)] = max(util.get((a, b), 0.0), rate_bps / LINK_CAPACITY_BPS)
        self.link_util = util

    def _update_flow_rates(self, now):
        rates = {}

        for k, (p, b) in self.round['flows'].items():
            prev = self.flow_prev.get(k)
            self.flow_prev[k] = (now, p, b)

            if prev is None or now - prev[0] <= 0:
                continue

            dt = now - prev[0]
            pps = max(0, p - prev[1]) / dt
            bps = max(0, b - prev[2]) * 8.0 / dt

            if pps > 0 or bps > 0:
                rates[k] = (pps, bps)

        # Current rates: used by detection and mitigation
        self.flow_rates = rates

        # Save the latest active readings for dashboard display
        for (src, dst), (pps, bps) in rates.items():
            self.flow_display_cache[(src, dst)] = {
                'src': src,
                'dst': dst,
                'pps': round(pps, 2),
                'Mbps': round(bps / 1e6, 6),
                'last_seen': now
            }

        # Bound display history to avoid unbounded memory growth.
        cutoff = now - 60.0
        self.flow_display_cache = {k: v for k, v in self.flow_display_cache.items()
                                   if v.get('last_seen', 0) >= cutoff}
        self.feature_display_cache = {k: v for k, v in self.feature_display_cache.items()
                                      if v.get('last_seen', 0) >= cutoff}

    # R1: features
    def _update_features(self, now):
        per_dst = defaultdict(list)
        for (src, dst), (pps, bps) in self.flow_rates.items():
            per_dst[dst].append((src, pps, bps))
        feats = {}
        for dst, entries in per_dst.items():
            n = len(entries)
            total_pps = sum(e[1] for e in entries)
            total_bps = sum(e[2] for e in entries)
            # Packet-weighted normalized Shannon entropy. Each source contributes
            # its measured packet rate, not one vote merely for being present.
            entropy = normalized_packet_weighted_entropy(pps for _, pps, _ in entries)
            paired = sum(1 for src, _, _ in entries if (dst, src) in self.flow_rates)
            feats[dst] = {
                'packet_rate': round(total_pps, 2),
                'byte_rate': round(total_bps, 1),
                'flow_count': n,
                'packets_per_flow': round(total_pps / n, 2) if n else 0.0,
                'src_ip_entropy': round(entropy, 4),
                'paired_flow_ratio': round(paired / n, 4) if n else 0.0,
                'timestamp': now,
            }
        self.features = feats

        # Keep the latest non-empty feature readings for dashboard display.
        # The ML detector still reads self.features (current round) only.
        for dst, values in feats.items():
            self.feature_display_cache[dst] = {
                **values,
                'last_seen': now
            }

        if self.detection_enabled:
            self._detect(now)

    # R4: detection
    def _detect(self, now):
        if self.model is None or self.scaler is None:
            return
        self.stats['rounds'] += 1
        vec = self.features.get(VICTIM_IP)
        if vec is None:
            self._register_clean(now)  # no traffic toward the victim this round
            return
        import numpy as np
        x = np.asarray([[vec[name] for name in FEATURE_NAMES]], dtype=float)
        try:
            xs = self.scaler.transform(x)
            pred = int(self.model.predict(xs)[0])
            self.logger.info("ML PREDICTION: pred=%s, features=%s", pred, x)
            prob = float(self.model.predict_proba(xs)[0][1]) \
                if hasattr(self.model, 'predict_proba') else 0.0
        except Exception as exc:
            self.logger.error('Inference failed: %s', exc)
            return
        if pred == 1:
            self.stats['alarm_rounds'] += 1
            if not self.attack['active']:
                # epoch= is parsed by scripts/detection_time.py (E2); keep this format
                self.logger.warning('DDoS DETECTED toward %s epoch=%.3f (confidence %.2f)',
                                    VICTIM_IP, now, prob)
                self.attack.update(active=True, since=now, last=now,
                                   confidence=prob, clean_periods=0)
            else:
                self.attack['last'] = now
            if self.mitigation_enabled:
                self._mitigate()
        else:
            self._register_clean(now)

    def _register_clean(self, now):
        if self.attack['active']:
            self.attack['clean_periods'] += 1
            if self.attack['clean_periods'] >= CLEAN_PERIODS_TO_UNBLOCK:
                self.logger.info('Attack over after %d clean rounds - unblocking',
                                 self.attack['clean_periods'])
                self._unblock_all()
                self.attack.update(active=False, since=None, confidence=None, clean_periods=0)

    # R5: mitigation
    def _mitigate(self):
        if not self.mitigation_enabled:
            return

        entries = [(src, pps) for (src, dst), (pps, _) in self.flow_rates.items()
                   if dst == VICTIM_IP]
        if not entries:
            return
        entries.sort(key=lambda e: -e[1])  # biggest contributors first
        total = sum(p for _, p in entries)
        if total <= 0:
            return
        acc, attackers = 0.0, []
        for src, p in entries:
            if p / total < MIN_SOURCE_SHARE:
                break  # small sources are normal clients: keep them
            attackers.append(src)
            acc += p
            if acc >= ATTACK_COVERAGE * total:
                break
        for ip in attackers:
            if ip in self.blocked or ip == VICTIM_IP:
                continue
            loc = self.ip_loc.get(ip)
            if loc is None:
                continue  # source not located (e.g. spoofed): cannot place a rule
            self._block_source(loc[0], ip)

    def _block_source(self, dpid, src_ip):
        if not self.mitigation_enabled or src_ip == VICTIM_IP:
            return

        dp = self.datapaths.get(dpid)
        if dp is None:
            return
        ofproto, parser = dp.ofproto, dp.ofproto_parser
        match = parser.OFPMatch(eth_type=ether_types.ETH_TYPE_IP,
                                ipv4_src=src_ip, ipv4_dst=VICTIM_IP)
        if self.rate_limit_pps > 0:  # Rate Limiting
            out_port = self._port_toward(dpid, VICTIM_IP)

            if out_port is None:
                return

            meter_id = self.next_meter_id
            self.next_meter_id += 1

            bands = [
                parser.OFPMeterBandDrop(
                    rate=self.rate_limit_pps,
                    burst_size=self.rate_limit_pps * 2
                )
            ]

            dp.send_msg(
                parser.OFPMeterMod(
                    datapath=dp,
                    command=ofproto.OFPMC_ADD,
                    flags=ofproto.OFPMF_PKTPS,
                    meter_id=meter_id,
                    bands=bands
                )
            )

            inst = [
                parser.OFPInstructionMeter(meter_id=meter_id),
                parser.OFPInstructionActions(
                    ofproto.OFPIT_APPLY_ACTIONS,
                    [parser.OFPActionOutput(out_port)]
                )
            ]

            self._add_flow(
                dp,
                MITIGATION_PRIORITY,
                match,
                instructions=inst
            )

            self.flow_prev.pop((src_ip, VICTIM_IP), None)
            self.blocked[src_ip] = {
                'dpid': dpid,
                'meter_id': meter_id
            }

            self.logger.warning(
                'Rate-limited %s at s%d (meter %d, %d pps)',
                src_ip, dpid, meter_id, self.rate_limit_pps
            )

        else:  # Hard Drop
            self._add_flow(
                dp,
                MITIGATION_PRIORITY,
                match,
                instructions=[]
            )

            self.flow_prev.pop((src_ip, VICTIM_IP), None)
            self.blocked[src_ip] = {
                'dpid': dpid,
                'meter_id': None
            }

            self.logger.warning(
                'Blocked %s at ingress switch s%d',
                src_ip, dpid
            )

    def _port_toward(self, dpid, dst_ip):
        dst = self.ip_loc.get(dst_ip)
        if dst is None:
            return None
        path = self._path(dpid, dst[0])
        if path is None:
            return None
        if len(path) == 1:
            return dst[1]
        return self.adj.get((dpid, path[1]))

    def _unblock_all(self):
        for ip, info in list(self.blocked.items()):
            dp = self.datapaths.get(info['dpid'])
            if dp is not None:
                ofproto, parser = dp.ofproto, dp.ofproto_parser
                match = parser.OFPMatch(eth_type=ether_types.ETH_TYPE_IP,
                                        ipv4_src=ip, ipv4_dst=VICTIM_IP)
                dp.send_msg(parser.OFPFlowMod(datapath=dp, priority=MITIGATION_PRIORITY,
                                              match=match,
                                              command=ofproto.OFPFC_DELETE_STRICT,
                                              out_port=ofproto.OFPP_ANY,
                                              out_group=ofproto.OFPG_ANY))
                if info['meter_id']:
                    dp.send_msg(parser.OFPMeterMod(datapath=dp, command=ofproto.OFPMC_DELETE,
                                                   flags=0, meter_id=info['meter_id']))
            del self.blocked[ip]
            self.flow_prev.pop((ip, VICTIM_IP), None)
            self.logger.info('Unblocked %s', ip)


# REST API (C5)
class Track2REST(ControllerBase):
    def __init__(self, req, link, data, **config):
        super().__init__(req, link, data, **config)
        self.app = data['track2_app']

    def _json(self, obj, status=200):
        return Response(
            status=status,
            content_type='application/json',
            charset='utf-8',
            body=json.dumps(obj).encode('utf-8')
        )

    @route('track', '/topology', methods=['GET'])
    def get_topology(self, req, **kwargs):
        hosts = [{'ip': ip, 'mac': self.app.ip_mac.get(ip),
                  'switch': 's%d' % loc[0], 'port': loc[1]}
                 for ip, loc in self.app.ip_loc.items()]
        return self._json({'switches': ['s%d' % d for d in self.app.graph.nodes], 'hosts': hosts})

    @route('track', '/links', methods=['GET'])
    def get_links(self, req, **kwargs):
        edges = sorted(tuple(sorted((a, b))) for a, b in self.app.graph.edges())
        return self._json([{'src': 's%d' % a, 'dst': 's%d' % b,
                            'utilization': round(self.app.link_util.get((a, b), 0.0), 4)}
                           for a, b in edges])

    @route('track', '/flows', methods=['GET'])
    def get_flows(self, req, **kwargs):
        now = time.time()
        result = []

        for flow in self.app.flow_display_cache.values():
            age = now - flow['last_seen']

            if age <= POLL_INTERVAL * 1.5:
                status = 'Active'
            elif age <= 15:
                status = 'Idle'
            else:
                status = 'Stale'

            result.append({
                'src': flow['src'],
                'dst': flow['dst'],
                'pps': flow['pps'] if status == 'Active' else 0,
                'Mbps': flow['Mbps'] if status == 'Active' else 0,
                'last_seen': flow['last_seen'],
                'status': status
            })

        return self._json(result)

    @route('track', '/features', methods=['GET'])
    def get_features(self, req, **kwargs):
        now = time.time()
        result = {}

        # Display the latest known feature values even when traffic becomes idle.
        # These cached values are never passed to the ML detector.
        for dst, values in self.app.feature_display_cache.items():
            age = max(0.0, now - values['last_seen'])
            status = (
                'Active'
                if age <= POLL_INTERVAL * 1.5
                else 'Idle'
            )
            result[dst] = {
                **values,
                'status': status
            }

        return self._json(result)

    @route('track', '/round', methods=['GET'])
    def get_round(self, req, **kwargs):
        # the recorder uses this to write one row per controller round (no duplicates)
        return self._json({'round': self.app.round_no, 'period': POLL_INTERVAL})

    @route('track2', '/attack', methods=['GET'])
    def get_attack(self, req, **kwargs):
        return self._json({
            'attack': self.app.attack,
            'stats': self.app.stats,
            'blocked_sources': sorted(self.app.blocked.keys()),
            'detection_enabled': self.app.detection_enabled,
            'mitigation_enabled': self.app.mitigation_enabled,
            'rate_limit_pps': self.app.rate_limit_pps,
            'mitigation_mode': (
                'rate_limit' if self.app.rate_limit_pps > 0 else 'drop'
            )
        })

    @route('track2', '/config', methods=['POST'])
    def post_config(self, req, **kwargs):
        """Validate and apply dashboard configuration atomically."""
        try:
            body = json.loads(req.body or b'{}')

            if not isinstance(body, dict):
                return self._json({
                    'success': False,
                    'message': 'Configuration must be a JSON object'
                }, status=400)

            # Read proposed values without changing controller state.
            detection_enabled = body.get(
                'detection_enabled',
                self.app.detection_enabled
            )
            mitigation_enabled = body.get(
                'mitigation_enabled',
                self.app.mitigation_enabled
            )
            rate_limit_pps = body.get(
                'rate_limit_pps',
                self.app.rate_limit_pps
            )

            # Validate all fields before applying any changes.
            if type(detection_enabled) is not bool:
                return self._json({
                    'success': False,
                    'message': 'detection_enabled must be a boolean'
                }, status=400)

            if type(mitigation_enabled) is not bool:
                return self._json({
                    'success': False,
                    'message': 'mitigation_enabled must be a boolean'
                }, status=400)

            if type(rate_limit_pps) is not int or rate_limit_pps < 0:
                return self._json({
                    'success': False,
                    'message': 'rate_limit_pps must be a non-negative integer'
                }, status=400)

            # Apply the validated settings.
            self.app.detection_enabled = detection_enabled
            self.app.mitigation_enabled = mitigation_enabled

            # Remove rules created with the previous configuration.
            self.app._unblock_all()
            self.app.rate_limit_pps = rate_limit_pps

            # If an attack is already active, immediately apply the new mode.
            if self.app.attack['active'] and self.app.mitigation_enabled:
                self.app._mitigate()

            return self._json({
                'success': True,
                'message': 'Configuration applied successfully',
                'detection_enabled': self.app.detection_enabled,
                'mitigation_enabled': self.app.mitigation_enabled,
                'rate_limit_pps': self.app.rate_limit_pps,
                'mitigation_mode': (
                    'rate_limit'
                    if self.app.rate_limit_pps > 0
                    else 'drop'
                ),
                'blocked_sources': sorted(self.app.blocked.keys())
            })

        except (ValueError, TypeError) as error:
            return self._json({
                'success': False,
                'message': str(error)
            }, status=400)

        except Exception as error:
            self.logger.exception('Configuration update failed')
            return self._json({
                'success': False,
                'message': 'Internal configuration error',
                'error': str(error)
            }, status=500)
