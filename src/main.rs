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

                let mut response = Vec::new();

                let mut dns_header = DnsHeader::default();
                dns_header.question_count_qdcount = 1;

                let dns_question = DnsQuestion::default();

                response.extend_from_slice(&dns_header.to_bytes());
                response.extend_from_slice(&dns_question.to_bytes());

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
