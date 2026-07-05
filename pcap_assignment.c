#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <pcap.h>
#include <arpa/inet.h>
#include "myheader.h"

/* MAC 주소를 사람이 읽기 쉬운 형식으로 출력 */
void print_mac(const u_char *mac) {
    printf("%02x:%02x:%02x:%02x:%02x:%02x",
           mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

/* TCP payload가 HTTP 메시지인지 간단히 확인 */
int is_http_payload(const unsigned char *payload, int len) {
    if (len <= 0) return 0;

    const char *methods[] = {
        "GET ", "POST ", "HEAD ", "PUT ", "DELETE ",
        "OPTIONS ", "PATCH ", "HTTP/"
    };

    for (int i = 0; i < 8; i++) {
        int method_len = strlen(methods[i]);
        if (len >= method_len && memcmp(payload, methods[i], method_len) == 0) {
            return 1;
        }
    }

    return 0;
}

/* HTTP 메시지에서 출력 가능한 문자만 화면에 출력 */
void print_http_message(const unsigned char *payload, int len) {
    printf("HTTP Message:\n");

    for (int i = 0; i < len; i++) {
        if (isprint(payload[i]) || payload[i] == '\r' || payload[i] == '\n' || payload[i] == '\t') {
            putchar(payload[i]);
        } else {
            putchar('.');
        }
    }

    printf("\n");
}

/* 패킷을 하나씩 받을 때 호출되는 콜백 함수 */
void got_packet(u_char *args, const struct pcap_pkthdr *header, const u_char *packet) {
    struct ethheader *eth = (struct ethheader *)packet;

    /* Ethernet Type이 IPv4가 아니면 무시 */
    if (ntohs(eth->ether_type) != 0x0800) {
        return;
    }

    /* Ethernet 헤더 다음 위치부터 IP 헤더 시작 */
    struct ipheader *ip = (struct ipheader *)(packet + sizeof(struct ethheader));

    /* TCP 패킷만 처리 */
    if (ip->iph_protocol != IPPROTO_TCP) {
        return;
    }

    /* IP header 길이는 ihl 값에 4를 곱해서 계산 */
    int ip_header_len = ip->iph_ihl * 4;

    /* TCP 헤더는 Ethernet + IP 헤더 뒤에서 시작 */
    struct tcpheader *tcp = (struct tcpheader *)(packet + sizeof(struct ethheader) + ip_header_len);

    /* TCP header 길이는 data offset 값에 4를 곱해서 계산 */
    int tcp_header_len = TH_OFF(tcp) * 4;

    /* 전체 IP 길이에서 IP/TCP 헤더 길이를 빼면 payload 길이 */
    int total_ip_len = ntohs(ip->iph_len);
    int payload_len = total_ip_len - ip_header_len - tcp_header_len;
    const unsigned char *payload = packet + sizeof(struct ethheader) + ip_header_len + tcp_header_len;

    printf("\n================ Packet ================\n");

    printf("Ethernet Header\n");
    printf("  Src MAC: ");
    print_mac(eth->ether_shost);
    printf("\n");
    printf("  Dst MAC: ");
    print_mac(eth->ether_dhost);
    printf("\n");

    printf("IP Header\n");
    printf("  Src IP: %s\n", inet_ntoa(ip->iph_sourceip));
    printf("  Dst IP: %s\n", inet_ntoa(ip->iph_destip));

    printf("TCP Header\n");
    printf("  Src Port: %u\n", ntohs(tcp->tcp_sport));
    printf("  Dst Port: %u\n", ntohs(tcp->tcp_dport));

    /* HTTP payload가 있으면 메시지를 출력 */
    if (payload_len > 0 && is_http_payload(payload, payload_len)) {
        print_http_message(payload, payload_len);
    } else {
        printf("HTTP Message: No HTTP data\n");
    }
}

int main() {
    pcap_t *handle;
    char errbuf[PCAP_ERRBUF_SIZE];
    struct bpf_program fp;
    char filter_exp[] = "tcp";
    bpf_u_int32 net = 0;

    /* 네트워크 인터페이스를 열고 실시간 패킷 캡처 시작 */
    handle = pcap_open_live("ens33", BUFSIZ, 1, 1000, errbuf);
    if (handle == NULL) {
        fprintf(stderr, "Could not open device: %s\n", errbuf);
        return 1;
    }

    /* TCP 패킷만 캡처하도록 BPF 필터 설정 */
    if (pcap_compile(handle, &fp, filter_exp, 0, net) == -1) {
        fprintf(stderr, "Could not compile filter: %s\n", pcap_geterr(handle));
        return 1;
    }

    if (pcap_setfilter(handle, &fp) != 0) {
        pcap_perror(handle, "Error");
        return 1;
    }

    printf("Start capturing TCP packets...\n");

    /* 패킷을 계속 캡처하면서 got_packet 함수 호출 */
    pcap_loop(handle, -1, got_packet, NULL);

    pcap_close(handle);
    return 0;
}
