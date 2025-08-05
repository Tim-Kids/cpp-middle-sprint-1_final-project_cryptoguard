#include <memory>
#include <array>
#include <vector>
#include <expected>
#include <sstream>
#include <sys/stat.h>
#include <fstream>
#include <experimental/propagate_const>

#include <boost/detail/indirect_traits.hpp>
#include <openssl/evp.h>
#include <openssl/err.h>

#include "crypto_guard_ctx.h"

namespace CryptoGuard {

using namespace std::literals;

struct AesCipherParams {
    struct cipherDeleter {
        void operator()(EVP_CIPHER* ptr) const noexcept {
            EVP_CIPHER_free(ptr);
        }
    };
    static const size_t KEY_SIZE = 32;  // AES-256 key size
    static const size_t IV_SIZE  = 16;  // AES block size (IV length)
    std::experimental::propagate_const<std::unique_ptr<EVP_CIPHER, cipherDeleter>> cipher =
        std::unique_ptr<EVP_CIPHER, cipherDeleter>(const_cast<EVP_CIPHER*>(EVP_aes_256_cbc()));  // Cipher algorithm

    int encrypt {};                              // 1 for encryption, 0 for decryption
    std::array<unsigned char, KEY_SIZE> key {};  // Encryption key
    std::array<unsigned char, IV_SIZE> iv {};    // Initialization vector
};

class CryptoGuardCtx::Impl {
    public:
    Impl() {
        // Загрузка таблицы алгоритмом библиотеки.
        OpenSSL_add_all_algorithms();
        // Загрузка кодов ошибок библиотеки.
        ERR_load_crypto_strings();
        // Создание криптографического контекста.
        cipherCtx_ = std::move(std::unique_ptr<EVP_CIPHER_CTX, evpCipherCtxDeleter>(EVP_CIPHER_CTX_new()));
        if(!cipherCtx_) {
            throw std::runtime_error("Cipher context creation failed."s);
        }
        mdCtx_ = std::move(std::unique_ptr<EVP_MD_CTX, evpMDCtxDeleter>(EVP_MD_CTX_new()));
        if(!mdCtx_) {
            throw std::runtime_error("Message digest creation failed."s);
        }
        md_ = std::move(std::unique_ptr<EVP_MD, evpMDDeleter>(const_cast<EVP_MD*>(EVP_sha256())));
        if(!md_) {
            throw std::runtime_error("SHA256 hash algorithm initialization failed."s);
        }
    }
    ~Impl() {
        EVP_cleanup();
    }
    void EncryptFile(std::iostream& inStream, std::iostream& outStream, std::string_view password);
    void DecryptFile(std::iostream& inStream, std::iostream& outStream, std::string_view password);
    std::string CalculateChecksum(std::iostream& inStream);

    private:
    static AesCipherParams CreateChiperParamsFromPassword(std::string_view password);
    static std::expected<bool, std::runtime_error> isStreamValid(std::iostream& stream);
    static void validateStreams(std::iostream& iStream, std::iostream& oStream);
    struct evpCipherCtxDeleter {
        void operator()(EVP_CIPHER_CTX* ctx) const noexcept {
            EVP_CIPHER_CTX_free(ctx);
        }
    };
    struct evpMDCtxDeleter {
        void operator()(EVP_MD_CTX* ctx) const noexcept {
            EVP_MD_CTX_free(ctx);
        }
    };
    struct evpMDDeleter {
        void operator()(EVP_MD* md) const noexcept {
            EVP_MD_free(md);
        }
    };

    std::unique_ptr<EVP_CIPHER_CTX, evpCipherCtxDeleter> cipherCtx_               = nullptr;
    std::unique_ptr<EVP_MD_CTX, evpMDCtxDeleter> mdCtx_                           = nullptr;
    std::experimental::propagate_const<std::unique_ptr<EVP_MD, evpMDDeleter>> md_ = nullptr;
};

void CryptoGuardCtx::Impl::EncryptFile(std::iostream& inStream, std::iostream& outStream, std::string_view password) {
    // Проверка состояния потоков.
    validateStreams(inStream, outStream);
    auto params    = CreateChiperParamsFromPassword(password);
    params.encrypt = 1;
    // Инициализируем cipher.
    if(!EVP_CipherInit_ex(cipherCtx_.get(), params.cipher.get(), nullptr, params.key.data(), params.iv.data(),
                          params.encrypt)) {
        if(auto err = ERR_get_error(); !err) {
            throw std::runtime_error("Failed to initialize cipher. "s + ERR_error_string(err, nullptr));
        }
    }
    // Буферы для шифрования входного потока и записи готовых данных в выходной.
    static constexpr uint16_t SIZE = 1024;
    std::array<uint8_t, SIZE> inBuf {};
    std::array<uint8_t, SIZE + EVP_MAX_BLOCK_LENGTH> outBuf {};
    int outLen    = 0;
    int bytesRead = 0;
    // Шифрование входного потока.
    while(true) {
        // Проверка состояния потоков.
        validateStreams(inStream, outStream);
        inStream.read(reinterpret_cast<char*>(inBuf.data()), SIZE);
        if(inStream.eof()) {  // Прочитали поток до конца.
            bytesRead = static_cast<int>(inStream.gcount());
            // Шифруем bytesRead байтов входного потока.
            if(!EVP_CipherUpdate(cipherCtx_.get(), outBuf.data(), &outLen, inBuf.data(), bytesRead)) {
                if(auto err = ERR_get_error(); !err) {
                    throw std::runtime_error("Failed to encrypt data. "s + ERR_error_string(err, nullptr));
                }
            }
            // Копируем шифрованные данные в выходной поток.
            outStream.write(reinterpret_cast<char*>(outBuf.data()), outLen);
            break;
        }
        bytesRead = static_cast<int>(inStream.gcount());
        // Шифруем bytesRead байтов входного потока.
        if(!EVP_CipherUpdate(cipherCtx_.get(), outBuf.data(), &outLen, inBuf.data(), bytesRead)) {
            if(auto err = ERR_get_error(); !err) {
                throw std::runtime_error("Failed to encrypt data. "s + ERR_error_string(err, nullptr));
            }
        }
        // Копируем шифрованные данные в выходной поток.
        outStream.write(reinterpret_cast<char*>(outBuf.data()), outLen);
    }
    // Заканчиваем работу с cipher.
    if(!EVP_CipherFinal_ex(cipherCtx_.get(), outBuf.data(), &outLen)) {
        if(auto err = ERR_get_error(); !err) {
            throw std::runtime_error("Failed to complete data encryption. "s + ERR_error_string(err, nullptr));
        }
    }
    // Копируем шифрованные данные (остаток) в выходной поток.
    outStream.write(reinterpret_cast<char*>(outBuf.data()), outLen);
}
void CryptoGuardCtx::Impl::DecryptFile(std::iostream& inStream, std::iostream& outStream, std::string_view password) {
    // Проверка состояния потоков.
    validateStreams(inStream, outStream);
    auto params = CreateChiperParamsFromPassword(password);
    // Инициализируем cipher.
    if(!EVP_DecryptInit_ex(cipherCtx_.get(), params.cipher.get(), nullptr, params.key.data(), params.iv.data())) {
        if(auto err = ERR_get_error(); !err) {
            throw std::runtime_error("Failed to initialize decryptor. "s + ERR_error_string(err, nullptr));
        }
    }
    // Буферы для дешифрования входного потока и записи готовых данных в выходной.
    static constexpr uint16_t SIZE = 1024;
    std::array<uint8_t, SIZE> inBuf {};
    std::array<uint8_t, SIZE + EVP_MAX_BLOCK_LENGTH> outBuf {};
    int outLen    = 0;
    int bytesRead = 0;
    // Дешифрование входного потока.
    while(true) {
        // Проверка состояния потоков.
        validateStreams(inStream, outStream);
        inStream.read(reinterpret_cast<char*>(inBuf.data()), SIZE);
        if(inStream.eof()) {  // Прочитали поток до конца.
            bytesRead = static_cast<int>(inStream.gcount());
            // Дешифруем bytesRead байтов входного потока.
            if(!EVP_DecryptUpdate(cipherCtx_.get(), outBuf.data(), &outLen, inBuf.data(), bytesRead)) {
                if(auto err = ERR_get_error(); !err) {
                    throw std::runtime_error("Failed to decrypt data. "s + ERR_error_string(err, nullptr));
                }
            }
            // Копируем шифрованные данные в выходной поток.
            outStream.write(reinterpret_cast<char*>(outBuf.data()), outLen);
            break;
        }
        bytesRead = static_cast<int>(inStream.gcount());
        // Шифруем bytesRead байтов входного потока.
        if(!EVP_DecryptUpdate(cipherCtx_.get(), outBuf.data(), &outLen, inBuf.data(), bytesRead)) {
            if(auto err = ERR_get_error(); !err) {
                throw std::runtime_error("Failed to decrypt data. "s + ERR_error_string(err, nullptr));
            }
        }
        // Копируем шифрованные данные в выходной поток.
        outStream.write(reinterpret_cast<char*>(outBuf.data()), outLen);
    }
    // Заканчиваем работу с cipher.
    if(!EVP_DecryptFinal_ex(cipherCtx_.get(), outBuf.data(), &outLen)) {
        if(auto err = ERR_get_error(); !err) {
            throw std::runtime_error("Failed to complete data decryption. "s + ERR_error_string(err, nullptr));
        }
    }
    // Копируем шифрованные данные (остаток) в выходной поток.
    outStream.write(reinterpret_cast<char*>(outBuf.data()), outLen);
}
AesCipherParams CryptoGuardCtx::Impl::CreateChiperParamsFromPassword(std::string_view password) {
    AesCipherParams params;
    constexpr std::array<unsigned char, 8> salt = {'1', '2', '3', '4', '5', '6', '7', '8'};

    int result = EVP_BytesToKey(params.cipher.get(), EVP_sha256(), salt.data(),
                                reinterpret_cast<const unsigned char*>(password.data()),
                                static_cast<int>(password.size()), 1, params.key.data(), params.iv.data());

    if(result == 0) {
        if(auto err = ERR_get_error(); !err) {
            throw std::runtime_error("Failed to create a key from password. "s + ERR_error_string(err, nullptr));
        }
    }

    return params;
}
std::expected<bool, std::runtime_error> CryptoGuardCtx::Impl::isStreamValid(std::iostream& stream) {
    if(stream.good()) {
        return true;
    }
    if(stream.bad()) {
        return std::unexpected<std::runtime_error>("Failed to read data due to critical error!");
    }
    if(stream.fail()) {
        return std::unexpected<std::runtime_error>("Failed to read data due to format error!");
    }
    // if(stream.eof())    // Пропускаем повторную проверку, т.к. в Encrypt/DecryptFile::while() она есть.
    return false;
}
void CryptoGuardCtx::Impl::validateStreams(std::iostream& iStream, std::iostream& oStream) {
    if(auto iValid = isStreamValid(iStream); !iValid) {
        throw std::runtime_error(iValid.error().what());
    }
    if(auto oValid = isStreamValid(oStream); !oValid) {
        throw std::runtime_error(oValid.error().what());
    }
}
std::string CryptoGuardCtx::Impl::CalculateChecksum(std::iostream& inStream) {
    // Проверка состояния потока.
    if(auto iValid = isStreamValid(inStream); !iValid) {
        throw std::runtime_error(iValid.error().what());
    }
    std::string inData;
    inStream >> inData;
    if(inData.empty()) {
        throw std::runtime_error("Usage: CryptoGuard checksum <digest name>\n");
    }

    std::array<unsigned char, EVP_MAX_MD_SIZE> hash {};
    uint32_t hashLen = 0;

    // Инициализируем message digest.
    if(!EVP_DigestInit_ex2(mdCtx_.get(), md_.get(), nullptr)) {
        if(auto err = ERR_get_error(); !err) {
            throw std::runtime_error("Message digest initialization failed. "s + ERR_error_string(err, nullptr));
        }
    }

    // Вычисление хеша.
    if(!EVP_DigestUpdate(mdCtx_.get(), inData.data(), inData.length())) {
        if(auto err = ERR_get_error(); !err) {
            throw std::runtime_error("Message digest update failed. "s + ERR_error_string(err, nullptr));
        }
    }
    // Заканчиваем работу c хешированием.
    if(!EVP_DigestFinal_ex(mdCtx_.get(), hash.data(), &hashLen)) {
        if(auto err = ERR_get_error(); !err) {
            throw std::runtime_error("Message digest finalization failed. "s + ERR_error_string(err, nullptr));
        }
    }
    std::stringstream ss;
    for(uint32_t i = 0; i < hashLen; ++i) {
        ss << std::hex << hash[i];
    }
    return ss.str();
}
CryptoGuardCtx::CryptoGuardCtx(): pImpl_(std::make_unique<Impl>()) {}
CryptoGuardCtx::~CryptoGuardCtx() = default;
void CryptoGuardCtx::EncryptFile(std::iostream& inStream, std::iostream& outStream, std::string_view password) {
    getImpl()->EncryptFile(inStream, outStream, password);
}
void CryptoGuardCtx::DecryptFile(std::iostream& inStream, std::iostream& outStream, std::string_view password) {
    getImpl()->DecryptFile(inStream, outStream, password);
}
std::string CryptoGuardCtx::CalculateChecksum(std::iostream& inStream) {
    return getImpl()->CalculateChecksum(inStream);
}

}  // namespace CryptoGuard
