package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"io"
)

func encrypt(text, key string) string {
	block, _ := aes.NewCipher([]byte(key))
	gcm, _ := cipher.NewGCM(block)
	nonce := make([]byte, gcm.NonceSize())
	io.ReadFull(rand.Reader, nonce)
	ciphertext := gcm.Seal(nonce, nonce, []byte(text), nil)
	return base64.StdEncoding.EncodeToString(ciphertext)
}

func decrypt(ciphertext, key string) string {
	data, _ := base64.StdEncoding.DecodeString(ciphertext)
	block, _ := aes.NewCipher([]byte(key))
	gcm, _ := cipher.NewGCM(block)
	nonce, ciphertextBytes := data[:gcm.NonceSize()], data[gcm.NonceSize():]
	plaintext, _ := gcm.Open(nil, nonce, ciphertextBytes, nil)
	return string(plaintext)
}

func main() {
	key := "12345678901234567890123456789012" // 32-byte key for AES-256

	fmt.Print("Enter a password to store: ")
	var pass string
	fmt.Scanln(&pass)

	encrypted := encrypt(pass, key)
	fmt.Println("🔒 Encrypted:", encrypted)

	decrypted := decrypt(encrypted, key)
	fmt.Println("🔓 Decrypted:", decrypted)
}
