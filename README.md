# hep2pcap 

__hep2pcap__ can extract the contents of [HEP / EEP](https://github.com/sipcapture/HEP) packets into
a pcap file.

Each packet in the resulting pcap file consists of fake Ethernet, IP and UDP layers containing
information extracted from the HEP packet.

Currently, only HEP3 is supported.

## Usage

Either provide a pcap file that contains HEP packets:

```sh
hep2pcap -if in.pcap -o out.pcap
```

Or receive HEP packets over UDP:

```sh
hep2pcap -iu :9060 -o out.pcap
```
