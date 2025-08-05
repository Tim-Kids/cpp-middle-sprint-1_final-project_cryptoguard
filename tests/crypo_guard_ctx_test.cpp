#include <gtest/gtest.h>
#include <cstring>

#include "crypto_guard_ctx.h"

namespace CryptoGuard {

using namespace std::literals;

struct MyCryptoGuardImplTest: public testing::Test {
    std::unique_ptr<CryptoGuardCtx> guardCtx_ = nullptr;

    void SetUp() override {
        guardCtx_ = std::make_unique<CryptoGuardCtx>();
    }
};

void resetStream(std::stringstream& ss) {
    ss.clear();
    ss.str("");
}

TEST_F(MyCryptoGuardImplTest, doEncryptSuccess) {
    std::stringstream iSS;
    std::stringstream oSS;

    iSS << "01234567890123456789"s;
    ASSERT_NO_THROW(guardCtx_->EncryptFile(iSS, oSS, "12341234"));
}

TEST_F(MyCryptoGuardImplTest, doEncryptInStreamThrow) {
    std::stringstream iSS;
    std::stringstream oSS;
    std::stringstream ss;

    iSS.setstate(std::ios::failbit);  // Имитируем ошибку форматирования при чтении в поток.

    ASSERT_THROW(guardCtx_->EncryptFile(iSS, oSS, {}), std::runtime_error);

    try {
        ss << "Failed to read data due to format error!";
        guardCtx_->EncryptFile(iSS, oSS, {});
    }
    catch(const std::runtime_error& e) {
        ASSERT_EQ(e.what(), ss.str());
    }
}

TEST_F(MyCryptoGuardImplTest, doEncryptOutStreamThrow) {
    std::stringstream iSS;
    std::stringstream oSS;
    std::stringstream ss;

    oSS.setstate(std::ios::badbit);  // Имитируем критическую ошибку при чтении в поток.

    ASSERT_THROW(guardCtx_->EncryptFile(iSS, oSS, {}), std::runtime_error);

    try {
        ss << "Failed to read data due to critical error!";
        guardCtx_->EncryptFile(iSS, oSS, {});
    }
    catch(const std::runtime_error& e) {
        ASSERT_EQ(e.what(), ss.str());
    }
}

TEST_F(MyCryptoGuardImplTest, doDecryptSuccess) {
    std::stringstream iSS;
    std::stringstream oSS;

    const std::string password  = "12341234"s;
    const std::string plainText = "Have U heard they've just released a brand new SHA-algorithm?"s;

    iSS << plainText;
    guardCtx_->EncryptFile(iSS, oSS, password);

    resetStream(iSS);  // Меняем местами шифрованные и нешифрованные данные,
    iSS << oSS.str();  // корректно очищая перед этим
    resetStream(oSS);  // соответсвтующие потоки.

    guardCtx_->DecryptFile(iSS, oSS, password);

    ASSERT_EQ(oSS.str(), plainText);
}

TEST_F(MyCryptoGuardImplTest, doDecryptInStreamThrow) {
    std::stringstream iSS;
    std::stringstream oSS;
    std::stringstream ss;

    iSS.setstate(std::ios::failbit);  // Имитируем ошибку форматирования при чтении в поток.

    ASSERT_THROW(guardCtx_->DecryptFile(iSS, oSS, {}), std::runtime_error);

    try {
        ss << "Failed to read data due to format error!";
        guardCtx_->EncryptFile(iSS, oSS, {});
    }
    catch(const std::runtime_error& e) {
        ASSERT_EQ(e.what(), ss.str());
    }
}

TEST_F(MyCryptoGuardImplTest, doDecryptOutStreamThrow) {
    std::stringstream iSS;
    std::stringstream oSS;
    std::stringstream ss;

    oSS.setstate(std::ios::badbit);  // Имитируем критическую ошибку при чтении в поток.

    ASSERT_THROW(guardCtx_->EncryptFile(iSS, oSS, {}), std::runtime_error);

    try {
        ss << "Failed to read data due to critical error!";
        guardCtx_->EncryptFile(iSS, oSS, {});
    }
    catch(const std::runtime_error& e) {
        ASSERT_EQ(e.what(), ss.str());
    }
}

TEST_F(MyCryptoGuardImplTest, doChecksumInStreamThrowFailbit) {
    std::stringstream iSS;
    std::stringstream ss;

    iSS.setstate(std::ios::failbit);  // Имитируем ошибку форматирования при чтении в поток.

    ASSERT_THROW(guardCtx_->CalculateChecksum(iSS), std::runtime_error);

    try {
        ss << "Failed to read data due to format error!";
        guardCtx_->CalculateChecksum(iSS);
    }
    catch(const std::runtime_error& e) {
        ASSERT_EQ(e.what(), ss.str());
    }
}

TEST_F(MyCryptoGuardImplTest, doChecksumInStreamThrowBadbit) {
    std::stringstream iSS;
    std::stringstream ss;

    iSS.setstate(std::ios::badbit);  // Имитируем критическую ошибку при чтении в поток.

    ASSERT_THROW(guardCtx_->CalculateChecksum(iSS), std::runtime_error);

    try {
        ss << "Failed to read data due to critical error!";
        guardCtx_->CalculateChecksum(iSS);
    }
    catch(const std::runtime_error& e) {
        ASSERT_EQ(e.what(), ss.str());
    }
}

TEST_F(MyCryptoGuardImplTest, doChecksumSuccess) {
    std::stringstream iSS;
    std::stringstream oSS;

    const std::string password  = "12341234"s;
    const std::string plainText = "Have U heard they've just released a brand new SHA-algorithm?"s;

    iSS << plainText;
    guardCtx_->EncryptFile(iSS, oSS, password);

    // Считаем хеш до шифрования.
    std::stringstream forHashBefore(iSS.str());
    auto hashBeforeEncryption = guardCtx_->CalculateChecksum(forHashBefore);

    resetStream(iSS);  // Меняем местами шифрованные и нешифрованные данные,
    iSS << oSS.str();  // корректно очищая перед этим
    resetStream(oSS);  // соответсвтующие потоки.

    guardCtx_->DecryptFile(iSS, oSS, password);
    ASSERT_EQ(oSS.str(), plainText);

    // Считаем хеш после шифрование + дешифрование.
    std::stringstream forHashAfter(oSS.str());
    auto hashAfterDecryption = guardCtx_->CalculateChecksum(forHashAfter);
    // Хеши данны до шифрования и после шифрование + дешифрование должны совпадать.
    ASSERT_EQ(hashBeforeEncryption, hashAfterDecryption);
}

}  // namespace CryptoGuard
