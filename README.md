# pyfirewall

Its A Small Python Firewall It have The demo files.

# Description

A Firewall based-python its filtering, it has ordered rules and have policy
and it can know the SYN Flood and the logging its checks the packets, and its work as a library
its just a CLI Tool no need for root only run it 

## Project layout

```
pyfirewall/
  packet.py   
  rules.py    
  engine.py   
  cli.py      
rules.conf    
traffic.txt   
tests/        
```

## HOW TO RUN IT

```bash
python -m pyfirewall check -r rules.conf -t traffic.txt

python -m pyfirewall check -r rules.conf -t traffic.txt --syn-limit 5

python -m pyfirewall test -r rules.conf "in tcp 8.8.8.8:5000 10.0.0.5:22 S"

python -m unittest discover -s tests -v
```

## Rules

```
<allow|deny|drop> <in|out|any> <tcp|udp|icmp|any> from <src> to <dst> [log]
default <allow|deny|drop>
```

`src` and `dst` can be `any`, an IP or a CIDR, with an optional `:port` or `:low-high`.
`deny` and `drop` can both block the packet. They are kept splited so a real backend can
reject (send a reset) for one and silently discard for the other.

Example:

```
default deny
drop  in  any from 203.0.113.0/24 to any log
allow in  tcp from any to 10.0.0.5:443
allow in  tcp from 192.168.1.0/24 to 10.0.0.5:22 log
```


## How the state tracking works

- IT allowed TCP SYN (or the first UDP/ICMP packet) start a tracked connection.
  After that, packets in both directions pass until a FIN/RST or the timeout for (120s).
- In stateful mode a TCP packet he doesn't start a connection and he doesn't belong to
  one is he start to dropped as invalid.


## License

MIT, Copyright (c) 2026 Ahmad Alhalawani. See [LICENSE](LICENSE).

## Author

**Ahmad Alhalawani**

## AI Usage

I use Ai only in the for the spcaes and fo rclean the code shape to be orderly
and i use him to add in the right meaning the # cominet sin the code
