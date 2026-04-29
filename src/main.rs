use std::net::UdpSocket;

mod dns;
use dns::*;

fn main() {
    // You can use print statements as follows for debugging, they'll be visible when running tests.
    // println!("Logs from your program will appear here!");

    let udp_socket = UdpSocket::bind("127.0.0.1:2053").expect("Failed to bind to address");
    let mut buf = [0; 512];

    loop {
        match udp_socket.recv_from(&mut buf) {
            Ok((size, source)) => {
                println!("Received {} bytes from {}", size, source);
                let rcvd_dns_header = DnsHeader::from_bytes(&buf);
                let rcvd_dns_question = DnsQuestion::from_bytes(&buf[12..]);

                let mut response = Vec::new();

                let mut dns_header = DnsHeader::default();
                dns_header.question_count_qdcount = 1; // question count
                dns_header.answer_record_count_ancount = 1; // answer count
                dns_header.packet_identifier_id = rcvd_dns_header.packet_identifier_id;
                dns_header.operation_code_opcode = rcvd_dns_header.operation_code_opcode;
                dns_header.recursion_desired = rcvd_dns_header.recursion_desired;
                dns_header.response_code_rcode = rcvd_dns_header.response_code_rcode;

                let mut dns_question = DnsQuestion::default();
                dns_question.name = rcvd_dns_question.name.clone();

                let mut dns_answer = DnsAnswer::default();
                dns_answer.question.name = rcvd_dns_question.name;

                response.extend_from_slice(&dns_header.to_bytes());
                response.extend_from_slice(&dns_question.to_bytes());
                response.extend_from_slice(&dns_answer.to_bytes());

                udp_socket
                    .send_to(&response, source)
                    .expect("Failed to send response");
            }
            Err(e) => {
                eprintln!("Error receiving data: {}", e);
                break;
            }
        }
    }
}
