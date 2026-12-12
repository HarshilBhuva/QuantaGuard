use rsa::{RsaPrivateKey, RsaPublicKey};

fn generate_keypair() {
    let mut rng = rand::thread_rng();
    let bits = 2048;
    let priv_key = RsaPrivateKey::new(&mut rng, bits).expect("failed to generate key");
    let pub_key = RsaPublicKey::from(&priv_key);

    let data = b"secret message";
    let enc_data = pub_key.encrypt(&mut rng, rsa::Pkcs1v15Encrypt, data).unwrap();
    let dec_data = priv_key.decrypt(rsa::Pkcs1v15Encrypt, &enc_data).unwrap();
}
