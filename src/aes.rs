const RCON_CONSTANTS: [u32; 10] = [
    0x01000000, 0x02000000, 0x04000000, 0x08000000, 0x10000000, 0x20000000, 0x40000000, 0x80000000,
    0x1b000000, 0x36000000,
];

const AES_SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

const IV: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];

pub enum Mode {
    Ecb,
    Cbc,
}
pub enum Operation {
    Crypt,
    Decrypt,
}

pub struct Aes {
    message: Vec<u8>,
    key: [u8; 16],
    key_schedule: [u32; 44],
    mode: Mode,
    operation: Operation,
}

impl Aes {
    pub fn new(message: Vec<u8>, key: [u8; 16], operation: Operation, mode: Mode) -> Aes {
        // ####################################################################################
        // STEP-1 KEY SCHEDULE
        // ####################################################################################
        // key always needs to be 128bits thats y AES-128 encryption
        // current key we have is in bytes (8 bits each) u8
        // convert existing key u8 total 16 into u32 total 4
        // so 4 u32 we will get form key and rest 40 u32 we will derive from key that we have
        // so total of 11 (128 bits each) keys we will have
        // so i dont exactly have to remember formula that will be used to compute rest of 40 u32's number.
        let mut expanded_key = [0u32; 44];
        for (i, chunk) in key.chunks(4).enumerate() {
            expanded_key[i] = u32::from_be_bytes(chunk.try_into().unwrap());
        }
        for i in 4..44 {
            let mut temp = expanded_key[i - 1];
            if i % 4 == 0 {
                temp = Self::rot_word(temp);
                temp = Self::subword(temp);
                temp = temp ^ RCON_CONSTANTS[i / 4 - 1]
            }
            expanded_key[i] = expanded_key[i - 4] ^ temp;
        }
        Aes {
            message,
            key,
            operation,
            key_schedule: expanded_key,
            mode,
        }
    }

    pub fn pad_message(&mut self) {
        // ##########################################################################################
        // STEP-2 PADDING
        // ##########################################################################################
        // so this padding step is diff from hashing algos but core idea is same
        // same in a way that message needs to be always exact multiple of 16
        // if its not then no of bytes needed to make it 16 multiple will keep on adding until it is 16 multiple
        // suppose message length was total 14 bytes so 2 bytes short to become 16 mulitple so we will keep adding 2(u8) until total 16 bytes
        // and if length already 16 bytes then still ateaslt once remaining byte number will be added
        // as per formual so we will still add 16 u8, 16 more times.
        let missing_bytes = 16 - (self.message.len() % 16) as u8;
        loop {
            self.message.push(missing_bytes);
            if self.message.len() % 16 == 0 {
                break;
            };
        }
    }
    // ##################################################################################
    // DECRYPTION
    // ##################################################################################
    pub fn decrypt(&self) {
        let mut decrypted_text: Vec<u8> = Vec::new();
        let mut prev_block = IV;
        for chunk in self.message.chunks(16) {
            let mut state: [[u8; 4]; 4] =
                std::array::from_fn(|row| std::array::from_fn(|col| chunk[row + col * 4]));

            self.add_round_key(&mut state, 10);
            for round in (1..=9).rev() {
                Self::inv_shift_row(&mut state);
                Self::inv_sub_bytes(&mut state);
                self.add_round_key(&mut state, round);
                Self::inv_mix_columns(&mut state);
            }
            Self::inv_sub_bytes(&mut state);
            Self::inv_shift_row(&mut state);
            self.add_round_key(&mut state, 0);

            for col in 0..4 {
                for row in 0..4 {
                    match self.mode {
                        Mode::Cbc => decrypted_text.push(prev_block[row + col * 4] ^ state[row][col]),
                        Mode::Ecb => decrypted_text.push(state[row][col]), 
                    }
                }
            }
            prev_block = chunk.try_into().unwrap();
        }
        let pad_len = *decrypted_text.last().unwrap() as usize;
        decrypted_text.truncate(decrypted_text.len() - pad_len);
        println!("{}", String::from_utf8(decrypted_text.clone()).unwrap());
    }

    pub fn process_blocks(&self) -> Vec<u8> {
        let mut ciphered_text: Vec<u8> = Vec::new();
        let mut prev_block: [u8; 16] = IV;
        // ##################################################################################
        // STEP-3 BLOCK PROCESSING (ENCRYPTION)
        // ##################################################################################
        // taking chunk 16 whihc is one block
        // so per block processing since we know after padding message will always be 16 multiple
        for chunk in self.message.chunks(16) {
            // transforming each chunk (block) into 4x4 matrix
            // so first 4 bytes from chunk will act as C1 (column 1) [[0rc0, ...],[1rc0, ...], [2rc0, ...], [3rc0, ...]]
            // we will start filling colmn directon thts thw whole point.
            // each block or matric will go throught 11 transformation steps so remmeber we had 11 total keys (key schedule)
            // in each transformation round each key will be used
            let mut state: [[u8; 4]; 4] = match self.mode {
                Mode::Ecb => {
                    std::array::from_fn(|row| std::array::from_fn(|col| chunk[row + col * 4]))
                }

                Mode::Cbc => std::array::from_fn(|row| {
                    std::array::from_fn(|col| prev_block[row + col * 4] ^ chunk[row + col * 4])
                }),
            };
            self.add_round_key(&mut state, 0);
            for round in 1..=9 {
                Self::sub_bytes(&mut state);
                Self::shift_rows(&mut state);
                Self::column_mixer(&mut state);
                self.add_round_key(&mut state, round);
            }
            Self::sub_bytes(&mut state);
            Self::shift_rows(&mut state);
            self.add_round_key(&mut state, 10);
            // ###################################################################################
            // STEP-4
            // ###################################################################################
            // after 11 transformation rounds are done on each block (4x4 matrx)
            // way u entred each byte from chunk to create matrix ie filling colmn first
            // same approach column first pproach start pushing bytes into final res accumulator (ciphered_text)
            for col in 0..4 {
                for row in 0..4 {
                    ciphered_text.push(state[row][col]);
                }
            }
            prev_block = ciphered_text[(ciphered_text.len() - 16)..]
                .try_into()
                .unwrap();
        }
        for byte in &ciphered_text {
            print!("{:02x}", byte)
        }
        println!();
        ciphered_text
    }

    fn add_round_key(&self, state: &mut [[u8; 4]; 4], round: u8) {
        let round_key: [u32; 4] = self.key_schedule[round as usize * 4..(round as usize * 4) + 4]
            .try_into()
            .unwrap();
        let round_key_bytes: [u8; 16] = round_key
            .iter()
            .flat_map(|word| u32::to_be_bytes(*word))
            .collect::<Vec<u8>>()
            .try_into()
            .unwrap();

        state.iter_mut().enumerate().for_each(|(row, row_arr)| {
            row_arr
                .iter_mut()
                .enumerate()
                .for_each(|(col, byte)| *byte ^= round_key_bytes[row + (col * 4)]);
        });
    }
    // for encryption
    fn sub_bytes(state: &mut [[u8; 4]; 4]) {
        state
            .iter_mut()
            .flatten()
            .for_each(|byte| *byte = AES_SBOX[*byte as usize]);
    }
    // for decryption
    fn inv_sub_bytes(state: &mut [[u8; 4]; 4]) {
        state.iter_mut().flatten().for_each(|byte| {
            *byte = AES_SBOX.iter().position(|x| *x == *byte as u8).unwrap() as u8
        });
    }
    // for encryption
    fn shift_rows(state: &mut [[u8; 4]; 4]) {
        (1..4).for_each(|row| state[row].rotate_left(row));
    }
    // for decryption
    fn inv_shift_row(state: &mut [[u8; 4]; 4]) {
        (1..4).for_each(|row| state[row].rotate_right(row));
    }
    // for encryption
    fn column_mixer(state: &mut [[u8; 4]; 4]) {
        for col in 0..4 {
            let a = state[0][col];
            let b = state[1][col];
            let c = state[2][col];
            let d = state[3][col];

            state[0][col] = Self::x_time(a) ^ (Self::x_time(b) ^ b) ^ c ^ d;
            state[1][col] = a ^ Self::x_time(b) ^ (Self::x_time(c) ^ c) ^ d;
            state[2][col] = a ^ b ^ Self::x_time(c) ^ (Self::x_time(d) ^ d);
            state[3][col] = (Self::x_time(a) ^ a) ^ b ^ c ^ Self::x_time(d);
        }
    }
    // for decryption
    // GF(2^8):
    // I MYSELF STILL NEED CLARITY ON THIS, BRAIN DIED UNDERSTANDING MAYBE LATER -_-
    // 0% understanding of y we doing this, maybe just movin for now after 30mins of brain fuck.
    fn inv_mix_columns(state: &mut [[u8; 4]; 4]) {
        for col in 0..4 {
            let a = state[0][col];
            let b = state[1][col];
            let c = state[2][col];
            let d = state[3][col];

            let mul9 = |x: u8| Self::x_time(Self::x_time(Self::x_time(x))) ^ x;
            let mul11 = |x: u8| Self::x_time(Self::x_time(Self::x_time(x))) ^ Self::x_time(x) ^ x;
            let mul13 = |x: u8| {
                Self::x_time(Self::x_time(Self::x_time(x))) ^ Self::x_time(Self::x_time(x)) ^ x
            };
            let mul14 = |x: u8| {
                Self::x_time(Self::x_time(Self::x_time(x)))
                    ^ Self::x_time(Self::x_time(x))
                    ^ Self::x_time(x)
            };

            state[0][col] = mul14(a) ^ mul11(b) ^ mul13(c) ^ mul9(d);
            state[1][col] = mul9(a) ^ mul14(b) ^ mul11(c) ^ mul13(d);
            state[2][col] = mul13(a) ^ mul9(b) ^ mul14(c) ^ mul11(d);
            state[3][col] = mul11(a) ^ mul13(b) ^ mul9(c) ^ mul14(d);
        }
    }

    fn rot_word(x: u32) -> u32 {
        x.rotate_left(8)
    }

    fn subword(x: u32) -> u32 {
        let bytes = x.to_be_bytes();
        u32::from_be_bytes([
            AES_SBOX[bytes[0] as usize],
            AES_SBOX[bytes[1] as usize],
            AES_SBOX[bytes[2] as usize],
            AES_SBOX[bytes[3] as usize],
        ])
    }
    // for enxryption
    // very very hard to digest atlest for me
    // so normally in encryption data loss can not occur like hashing
    // but shift sometimes causes data loss right
    // GF(2^8):
    // I MYSELF STILL NEED CLARITY ON THIS, BRAIN DIED UNDERSTANDING MAYBE LATER -_-
    fn x_time(x: u8) -> u8 {
        if (x & 128) == 0 {
            x << 1
        } else {
            (x << 1) ^ 27
        }
    }
}
