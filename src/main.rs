use std::env;
use std::net::UdpSocket;

mod dns;
use dns::*;

fn main() {
    // You can use print statements as follows for debugging, they'll be visible when running tests.
    // println!("Logs from your program will appear here!");

    let args: Vec<String> = env::args().collect();

    let resolver_addr = args
        .windows(2)
        .find(|pair| pair[0] == "--resolver")
        .map(|pair| pair[1].clone())
        .expect("Expected --resolver <address>");

    // this is our udp server socket where we listen for incoming queries
    let udp_socket = UdpSocket::bind("127.0.0.1:2053").expect("Failed to bind to address");
    // this is our udp client socket from which we send queries to the resolver (it can't be the above socket)
    let resolver_socket = UdpSocket::bind("0.0.0.0:0").expect("Failed to bind resolver socket");

    // println!("Resolver address: {}", resolver_addr);
    // println!("Server socket local addr: {}", udp_socket.local_addr().unwrap());
    // println!("Resolver socket local addr: {}", resolver_socket.local_addr().unwrap());

    let mut buf = [0; 512];

    loop {
        match udp_socket.recv_from(&mut buf) {
            Ok((size, source)) => {
                println!("Received {} bytes from {}", size, source);

                // 12 bytes long
                let rcvd_dns_header = DnsHeader::from_bytes(&buf[..size]);

                // variable length. depends on number of questions and label content
                // starts at 12 bytes offset, but offset compression pointer is relative to full buffer
                // so we need to pass the full buffer here
                let rcvd_dns_questions =
                    DnsQuestion::from_bytes(&buf[..size], rcvd_dns_header.question_count_qdcount);

                let mut all_answers = Vec::new();
                let mut resolver_recursion_available = false;

                let mut upstream_header = DnsHeader::default();
                upstream_header.query_response_indicator_qr = false;
                upstream_header.packet_identifier_id = rcvd_dns_header.packet_identifier_id;
                upstream_header.operation_code_opcode = rcvd_dns_header.operation_code_opcode;
                upstream_header.recursion_desired = rcvd_dns_header.recursion_desired;
                upstream_header.question_count_qdcount = 1; // codecrafters spec requirement

                for question in &rcvd_dns_questions {
                    let mut upstream_query = Vec::new();

                    // all queries have the same header
                    upstream_query.extend_from_slice(&upstream_header.to_bytes());
                    upstream_query.extend_from_slice(&question.to_bytes());

                    resolver_socket
                        .send_to(&upstream_query, &resolver_addr)
                        .expect("Failed to forward query to resolver");

                    let mut resolver_buf = [0; 512];
                    // send one query at a time to the resolver
                    let (resolver_size, _) = resolver_socket
                        .recv_from(&mut resolver_buf)
                        .expect("Failed to receive response from resolver");

                    let resolver_header = DnsHeader::from_bytes(&resolver_buf[..resolver_size]);
                    resolver_recursion_available = resolver_header.recursion_available;

                    let answers = DnsAnswer::from_bytes(
                        &resolver_buf[..resolver_size],
                        resolver_header.question_count_qdcount,
                        resolver_header.answer_record_count_ancount,
                    );

                    // aggregate all the resolver answers into a single response
                    all_answers.extend(answers);
                }

                let mut response = Vec::new();

                let mut dns_header = DnsHeader::default();
                dns_header.packet_identifier_id = rcvd_dns_header.packet_identifier_id;
                dns_header.operation_code_opcode = rcvd_dns_header.operation_code_opcode;
                dns_header.recursion_desired = rcvd_dns_header.recursion_desired;
                dns_header.recursion_available = resolver_recursion_available;
                dns_header.response_code_rcode = rcvd_dns_header.response_code_rcode;

                dns_header.question_count_qdcount = rcvd_dns_questions.len() as u16;
                dns_header.answer_record_count_ancount = all_answers.len() as u16;

                response.extend_from_slice(&dns_header.to_bytes());

                for question in &rcvd_dns_questions {
                    response.extend_from_slice(&question.to_bytes());
                }

                for answer in &all_answers {
                    response.extend_from_slice(&answer.to_bytes());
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