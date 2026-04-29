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
    pub fn new(
        mut self,
        id: u16,
        qr: bool,
        opcode: u8,
        aa: bool,
        tc: bool,
        rec_des: bool,
        rec_ava: bool,
        z: u8,
        rcode: u8,
        qdcount: u16,
        ancount: u16,
        nscount: u16,
        arcount: u16,
    ) {
        self.packet_identifier_id = id;
        self.query_response_indicator_qr = qr;
        self.operation_code_opcode = opcode;
        self.authoritative_answer_aa = aa;
        self.truncation_tc = tc;
        self.recursion_desired = rec_des;
        self.recursion_available = rec_ava;
        self.reserved_z = z;
        self.response_code_rcode = rcode;
        self.question_count_qdcount = qdcount;
        self.answer_record_count_ancount = ancount;
        self.authority_record_count_nscount = nscount;
        self.additional_record_count_arcount = arcount;
    }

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

        let mut dns_header = DnsHeader::default();
        dns_header.packet_identifier_id = id;
        dns_header.operation_code_opcode = opcode as u8;
        dns_header.recursion_desired = recursion_desired;
        dns_header.response_code_rcode = match opcode {
            0 => 0,
            _ => 4
        };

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
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::new();

        bytes.extend_from_slice(&self.question.to_bytes());
        bytes.extend_from_slice(&self.ttl.to_be_bytes());
        bytes.extend_from_slice(&self.rdlength.to_be_bytes());
        bytes.extend_from_slice(&self.rdata);

        bytes
    }
}

pub struct DnsMessage {
    pub header: DnsHeader,
    pub question: DnsQuestion,
    pub answer: DnsAnswer,
}