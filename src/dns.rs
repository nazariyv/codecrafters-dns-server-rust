#[derive(Debug)]
pub struct DnsHeader {
    pub packet_identifier_id: u16,
    pub query_response_indicator_qr: bool,
    pub operation_code_opcode: u8, // 4 bits (not 8)
    pub authoritative_answer_aa: bool,
    pub truncation_tc: bool,
    pub recursion_desired: bool,
    pub recursion_available: bool,
    pub reserved_z: u8,          // 3 bits
    pub response_code_rcode: u8, // 4 bits
    pub question_count_qdcount: u16,
    pub answer_record_count_ancount: u16,
    pub authority_record_count_nscount: u16,
    pub additional_record_count_arcount: u16,
}

impl DnsHeader {
    pub fn to_bytes(&self) -> [u8; 12] {
        let mut bytes = [0; 12];

        bytes[0..2].copy_from_slice(&self.packet_identifier_id.to_be_bytes());

        // ________
        // -_______ qr
        // -****___ opcode
        // -****|__ aa
        // -****|x_ tc
        // -****|x. rd
        bytes[2] = (self.query_response_indicator_qr as u8) << 7
            | (self.operation_code_opcode & 0x0F) << 3
            | (self.authoritative_answer_aa as u8) << 2
            | (self.truncation_tc as u8) << 1
            | (self.recursion_desired as u8);

        // ________
        // -_______ ra
        // -***____ z
        //-***xxxx rcode
        bytes[3] = (self.recursion_available as u8) << 7
            | (self.reserved_z & 0x07) << 4
            | (self.response_code_rcode & 0x0F);

        bytes[4..6].copy_from_slice(&self.question_count_qdcount.to_be_bytes());
        bytes[6..8].copy_from_slice(&self.answer_record_count_ancount.to_be_bytes());
        bytes[8..10].copy_from_slice(&self.authority_record_count_nscount.to_be_bytes());
        bytes[10..12].copy_from_slice(&self.additional_record_count_arcount.to_be_bytes());
        bytes
    }

    pub fn from_bytes(buf: &[u8]) -> Self {
        let id: u16 = u16::from_be_bytes(buf[0..2].try_into().unwrap());
        let flags = u16::from_be_bytes(buf[2..4].try_into().unwrap());

        // let qr = (flags >> 15) & 1;
        let opcode = (flags >> 11) & 0b1111;
        let recursion_desired: bool = ((flags >> 8) & 1) != 0;
        // let rcode = flags & 0b1111;
        let question_count = u16::from_be_bytes(buf[4..6].try_into().unwrap());
        let answer_count = u16::from_be_bytes(buf[6..8].try_into().unwrap());

        let mut dns_header = DnsHeader::default();
        dns_header.packet_identifier_id = id;
        dns_header.operation_code_opcode = opcode as u8;
        dns_header.recursion_desired = recursion_desired;
        dns_header.response_code_rcode = match opcode {
            0 => 0,
            _ => 4
        };
        dns_header.question_count_qdcount = question_count;
        dns_header.answer_record_count_ancount = answer_count;

        dns_header
    }
}

impl Default for DnsHeader {
    fn default() -> Self {
        DnsHeader {
            packet_identifier_id: 1234,
            query_response_indicator_qr: true,
            operation_code_opcode: 0,
            authoritative_answer_aa: false,
            truncation_tc: false,
            recursion_desired: false,
            recursion_available: false,
            reserved_z: 0,
            response_code_rcode: 0,
            question_count_qdcount: 0,
            answer_record_count_ancount: 0,
            authority_record_count_nscount: 0,
            additional_record_count_arcount: 0,
        }
    }
}

pub struct DnsQuestion {
    pub name: Vec<u8>,
    pub type_of_record: u16,
    pub class: u16,
}

impl DnsQuestion {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::new();

        bytes.extend_from_slice(&self.name);
        bytes.extend_from_slice(&self.type_of_record.to_be_bytes());
        bytes.extend_from_slice(&self.class.to_be_bytes());

        bytes
    }

    pub fn from_bytes(buf: &[u8], qdcount: u16) -> Vec<Self> {
        let mut dns_questions = Vec::new();
        // points at the very first <label> (which gives byte length of <content>)
        // this is the main cursor
        //
        // the offsets are relative to the full buffer packet
        let mut ptr: usize = 12;
    
        // compression scratch pad
        // 0xC000 = 1100_0000_0000_0000 -> offset identifier octet
        // 0x3FFF = 0011_1111_1111_1111 -> offset value
        //
        // assumption for codecrafters test:
        // 1/ very first domain can't be compressed, so it's safe to
        // initialize ptr to 0 offset. but in the spec, compression
        // for first question is not forbidden
        // another assumption is that there is no recursion in compression:
        // 2/ i.e. this is not allowed: A → B → A

        for _ in 0..qdcount {
            let name = read_dns_question_label(buf, &mut ptr);

            let type_of_record = u16::from_be_bytes(
                buf[ptr..ptr + 2].try_into().unwrap()
            );
            ptr += 2;

            let class = u16::from_be_bytes(
                buf[ptr..ptr + 2].try_into().unwrap()
            );
            ptr += 2;

            dns_questions.push(DnsQuestion {
                name,
                type_of_record,
                class,
            });
        }

        dns_questions
    }
}

pub fn read_dns_question_label(buf: &[u8], ptr: &mut usize) -> Vec<u8> {
    let mut name = Vec::new();

    loop {
        let current_byte = buf[*ptr];
        if current_byte == 0 {
            name.push(0);
            *ptr += 1;
            break;
        } else if current_byte & 0b1100_0000 == 0b1100_0000 {
            // top two bits are 11, indicating compression pointer
            let mut jump_ptr = (u16::from_be_bytes([buf[*ptr], buf[*ptr + 1]]) & 0b0011_1111_1111_1111) as usize;
            // advance the pointer by 2 bytes (16 bits)
            *ptr += 2;
            let suffix = read_dns_question_label(&buf, &mut jump_ptr);
            name.extend_from_slice(&suffix);
            break;
         } else {
            // keep reading the labels
            let len = current_byte as usize;
            name.push(len as u8);
            *ptr += 1;

            let content = &buf[*ptr..(*ptr + len)];
            name.extend_from_slice(content);

            *ptr += len as usize;
         }
    };

    name
}

impl Default for DnsQuestion {
    fn default() -> Self {
        DnsQuestion {
            name: b"\x0ccodecrafters\x02io\x00".to_vec(),
            type_of_record: 1,
            class: 1,
        }
    }
}

pub struct DnsAnswer {
    pub question: DnsQuestion,
    pub ttl: u32,
    #[allow(dead_code)]
    pub rdlength: u16,
    pub rdata: Vec<u8>
}

impl Default for DnsAnswer {
    fn default() -> Self {
        DnsAnswer { 
            question: DnsQuestion::default(),
            ttl: 60,
            rdlength: 4,
            rdata: b"\x08\x08\x08\x08".to_vec()
        }
    }
}

impl DnsAnswer {
    pub fn from_bytes(buf: &[u8], qdcount: u16, ancount: u16) -> Vec<Self> {
        let mut answers = Vec::new();
        let mut ptr: usize = 12;

        // move past question section
        for _ in 0..qdcount {
            let _name = read_dns_question_label(buf, &mut ptr);
            ptr += 4; // type + class
        }

        // parse answer section
        for _ in 0..ancount {
            let name = read_dns_question_label(buf, &mut ptr);

            let type_of_record = u16::from_be_bytes(buf[ptr..ptr + 2].try_into().unwrap());
            ptr += 2;

            let class = u16::from_be_bytes(buf[ptr..ptr + 2].try_into().unwrap());
            ptr += 2;

            let ttl = u32::from_be_bytes(buf[ptr..ptr + 4].try_into().unwrap());
            ptr += 4;

            let rdlength = u16::from_be_bytes(buf[ptr..ptr + 2].try_into().unwrap());
            ptr += 2;

            let rdata = buf[ptr..ptr + rdlength as usize].to_vec();
            ptr += rdlength as usize;

            answers.push(DnsAnswer {
                question: DnsQuestion {
                    name,
                    type_of_record,
                    class,
                },
                ttl,
                rdlength,
                rdata,
            });
        }

        answers
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::new();

        bytes.extend_from_slice(&self.question.name);
        bytes.extend_from_slice(&self.question.type_of_record.to_be_bytes());
        bytes.extend_from_slice(&self.question.class.to_be_bytes());
        bytes.extend_from_slice(&self.ttl.to_be_bytes());

        let rdlength = self.rdata.len() as u16;
        bytes.extend_from_slice(&rdlength.to_be_bytes());

        bytes.extend_from_slice(&self.rdata);

        bytes
    }
}

// pub struct DnsMessage {
//     pub header: DnsHeader,
//     pub question: DnsQuestion,
//     pub answer: DnsAnswer,
// }