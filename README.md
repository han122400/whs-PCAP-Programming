# PCAP Programming

## 코드 설명

이 프로그램은 C 기반 PCAP API를 사용하여 TCP 패킷을 캡처하고 패킷의 주요 정보를 출력합니다.

출력 정보는 다음과 같습니다.

- Ethernet Header: Source MAC / Destination MAC
- IP Header: Source IP / Destination IP
- TCP Header: Source Port / Destination Port
- HTTP Message

주요 구현 내용은 다음과 같습니다.

- `pcap_open_live()`를 사용하여 네트워크 인터페이스에서 패킷을 실시간 캡처
- BPF 필터를 `tcp`로 설정하여 TCP 패킷만 처리
- Ethernet Header에서 출발지 MAC 주소와 목적지 MAC 주소 추출
- IP Header에서 출발지 IP 주소와 목적지 IP 주소 추출
- TCP Header에서 출발지 포트와 목적지 포트 추출
- IP Header Length와 TCP Header Length를 이용하여 TCP payload 시작 위치 계산
- payload가 HTTP 요청 또는 응답 형식이면 HTTP Message로 출력

## 실행 방법

### 1. 컴파일

```bash
gcc pcap_assignment.c -o pcap_assignment -lpcap
```

### 2. 실행

```bash
sudo ./pcap_assignment
```

### 3. HTTP 트래픽 발생

다른 터미널에서 아래 명령어를 실행합니다.

```bash
curl http://example.com
```
