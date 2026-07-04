use std::io::{self, Write};
mod aes;

unsafe extern "system" {
    fn GetStdHandle(nStdHandle: u32) -> *mut std::ffi::c_void;
    fn GetConsoleMode(hConsoleHandle: *mut std::ffi::c_void, lpMode: *mut u32) -> i32;
    fn SetConsoleMode(hConsoleHandle: *mut std::ffi::c_void, dwMode: u32) -> i32;
    fn FlushConsoleInputBuffer(hConsoleInput: *mut std::ffi::c_void) -> i32;
}

unsafe extern "C" {
    fn _getch() -> i32;
}

// systme and C just defines how is responsible for clearing args or managing memeory
// i just build a rough mental model around ot
// using unsafe means telling compiler "trust me bro 🤡, no need to check it"
//  so u have to tell how mwwnory will be managed on high level
// fn or caller will manage memeory.

fn main() {
    let input_handle = unsafe { GetStdHandle(4294967286) };
    let out_handle = unsafe { GetStdHandle(4294967285) };

    let mut in_mode: u32 = 0;
    let mut out_mode: u32 = 0;

    // get handle to stdin stdout etc
    //  read current settings
    // modify settings

    unsafe { GetConsoleMode(input_handle, &mut in_mode) };
    unsafe { GetConsoleMode(out_handle, &mut out_mode) };

    const ENABLE_LINE_INPUT: u32 = 2;
    const ENABLE_ECHO_INPUT: u32 = 4;
    const ENABLE_PROCESSED_INPUT: u32 = 1;
    const ENABLE_VIRTUAL_TERMINAL_PROCESSING: u32 = 4;

    let options_operation = ["encrypt", "decrypt"];
    let options_mode = ["cbc", "ecb"];
    let selected: usize = 0;

    // so u might ask y 2 and 4
    // 1 = 0001
    // 2 = 0010
    // 4 = 1000
    // u32 = 32 bits right
    // each bit position is true/false of some config option for terminal, itna kafi ha mental model
    // else u will end up in hospital bro trust me 🥹
    // for cutom termial veiew u bascally disables the default behaviour
    // and write your own behavior like hit a hammer on my head whne user presses key "h" etc etc

    unsafe {
        SetConsoleMode(
            input_handle,
            in_mode & !(ENABLE_LINE_INPUT | ENABLE_ECHO_INPUT),
        )
    };

    unsafe { SetConsoleMode(out_handle, out_mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING) };

    print!("\x1B[s"); // saves cursor position

    // operation value
    render(selected, &options_operation);
    let operation = match terminal_listener(&options_operation) {
        0 => aes::Operation::Crypt,
        1 => aes::Operation::Decrypt,
        _ => aes::Operation::Crypt,
    };

    // mode value
    render(selected, &options_mode);
    let aes_mode = match terminal_listener(&options_mode) {
        0 => aes::Mode::Cbc,
        1 => aes::Mode::Ecb,
        _ => aes::Mode::Ecb,
    };

    // exiting raw terminal control to back to defualt
    unsafe {
        SetConsoleMode(
            input_handle,
            ENABLE_PROCESSED_INPUT | ENABLE_LINE_INPUT | ENABLE_ECHO_INPUT,
        )
    };
    unsafe { SetConsoleMode(out_handle, out_mode) };
    unsafe { FlushConsoleInputBuffer(input_handle) };

    // getting key
    let key: [u8; 16] = loop {
        print!("Enter Key: ");
        io::stdout().flush().unwrap();
        let mut temp = String::new();
        io::stdin().read_line(&mut temp).unwrap();
        let bytes: Vec<u8> = temp.trim().bytes().collect();
        let len = bytes.len();
        match bytes.try_into() {
            Ok(k) => break k,
            Err(_) => println!("key is {} bytes. needs to be exactly 16 bytes", len),
        }
    };
    println!();

    match operation {
        aes::Operation::Crypt => {
            print!("Enter message to encrypt: ");
            io::stdout().flush().unwrap();
            let mut input = String::new();
            io::stdin().read_line(&mut input).unwrap();
            let message = input.trim().bytes().collect();
            let mut encryptor = aes::Aes::new(message, key, operation, aes_mode);
            encryptor.pad_message();
            encryptor.process_blocks();
        }
        aes::Operation::Decrypt => {
            print!("Enter cipher to decrypt: ");
            io::stdout().flush().unwrap();
            let mut cipher = String::new();
            io::stdin().read_line(&mut cipher).unwrap();
            // let hex_str = std::env::args()
            //     .nth(2)
            //     .expect("Kindly enter message to decrypt");
            let ciphered_text: Vec<u8> = (0..cipher.trim().len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&cipher[i..i + 2], 16).expect("invalid hex: paste the encrypted hex output"))
                .collect();
            let decryptor = aes::Aes::new(ciphered_text, key, operation, aes_mode);
            decryptor.decrypt();
        }
    }
    println!();
}

fn render(selected: usize, options: &[&str]) {
    // without output handle this mf was not working and even output handle clear screen command not working uff clear screen command
    // so manually muvoing cusrsor up by 8 lines (jugar) this approach is weird
    // so now locking cursor position before render
    print!("\x1B[u"); // restore cursor to saved position
    println!("┌─────────────────────────┐");
    println!("│ AES-128 Encryption Tool │");
    println!("├─────────────────────────┤");
    for (i, option) in options.iter().enumerate() {
        if i == selected {
            println!("  \x1B[7m{:<22} \x1B[0m", option);
        } else {
            println!("  {:<22}", option);
        }
    }
    println!("└─────────────────────────┘");
    println!("  ↑↓ to navigate, Enter to select");
}

fn terminal_listener(options: &[&str]) -> usize {
    let mut selected: usize = 0;
    loop {
        let key = unsafe { _getch() };
        match key {
            113 => break, // user pressed q
            13 => break,  // user pressed enter
            224 => {
                let arrow = unsafe { _getch() };
                match arrow {
                    72 => {
                        if selected > 0 {
                            selected -= 1;
                        }
                    } // up
                    80 => {
                        if selected < options.len() - 1 {
                            selected += 1;
                        }
                    } //down
                    _ => {}
                }
                render(selected, &options);
            }
            _ => {}
        }
    }
    selected
}
