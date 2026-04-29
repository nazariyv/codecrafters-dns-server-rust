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
                // 12 bytes long
                let rcvd_dns_header = DnsHeader::from_bytes(&buf);
                // variable length. depends on number of questions and label content
                let rcvd_dns_questions = DnsQuestion::from_bytes(&buf, rcvd_dns_header.question_count_qdcount);

                // // checking if the test is sending us qdcount, so that when I parse
                // // the questions, I know exactly how many questions to expect
                // // Yes - the test does send us qdcount
                // println!("Received DNS header: {:?}", rcvd_dns_header);

                let mut response = Vec::new();

                let mut dns_header = DnsHeader::default();
                dns_header.packet_identifier_id = rcvd_dns_header.packet_identifier_id;
                dns_header.operation_code_opcode = rcvd_dns_header.operation_code_opcode;
                dns_header.recursion_desired = rcvd_dns_header.recursion_desired;
                dns_header.response_code_rcode = rcvd_dns_header.response_code_rcode;

                dns_header.question_count_qdcount = rcvd_dns_questions.len() as u16;
                dns_header.answer_record_count_ancount = rcvd_dns_questions.len() as u16;

                response.extend_from_slice(&dns_header.to_bytes());

                for question in &rcvd_dns_questions {
                    response.extend_from_slice(&question.to_bytes());
                }

                for question in &rcvd_dns_questions {
                    let mut dns_answer = DnsAnswer::default();
                    dns_answer.question.name = question.name.clone();
                    dns_answer.question.type_of_record = question.type_of_record;
                    dns_answer.question.class = question.class;
                    response.extend_from_slice(&dns_answer.to_bytes());
                }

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
