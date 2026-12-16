// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <qt/sharedmnregtxdialog.h>

#include <addresstype.h>
#include <consensus/amount.h>
#include <consensus/tx_check.h>
#include <consensus/validation.h>
#include <core_io.h>
#include <evo/dmn_types.h>
#include <evo/netinfo.h>
#include <evo/sharedcollateral.h>
#include <evo/specialtx.h>
#include <interfaces/node.h>
#include <interfaces/wallet.h>
#include <key_io.h>
#include <messagesigner.h>
#include <policy/policy.h>
#include <script/interpreter.h>
#include <util/strencodings.h>
#include <util/translation.h>

#include <bls/bls.h>
#include <coins.h>
#include <evo/providertx.h>
#include <interfaces/providertx.h>
#include <policy/feerate.h>
#include <primitives/transaction.h>
#include <pubkey.h>
#include <qt/guiutil.h>
#include <qt/masternodeoperationrunner.h>
#include <qt/masternodewidgets.h>
#include <qt/mnsharesession.h>
#include <qt/sharedmnwidgets.h>
#include <qt/walletmodel.h>
#include <script/script.h>
#include <span.h>
#include <uint256.h>
#include <util/result.h>

#include <univalue.h>

#include <QApplication>
#include <QByteArray>
#include <QClipboard>
#include <QHBoxLayout>
#include <QLabel>
#include <QLatin1Char>
#include <QLatin1String>
#include <QMessageBox>
#include <QPushButton>
#include <QSizePolicy>
#include <QVBoxLayout>
#include <Qt>

#include <algorithm>
#include <array>
#include <exception>
#include <initializer_list>
#include <memory>
#include <optional>
#include <set>
#include <stdint.h>
#include <utility>
#include <variant>
#include <vector>

class QWidget;

using namespace MasternodeWidgetUtil;

namespace {
//! What a participant's funding may cost on top of its shares: the network fee
//! when it is the one paying it, and a remainder too small to relay as change.
//! The same ceiling the session wizard applies to a fee it did not set itself.
constexpr CAmount MAX_EXPECTED_FUNDING_FEE{COIN / 100};

QString Card(const QString& title, const QStringList& rows)
{
    return QStringLiteral("<p><b>%1</b><br>%2</p>").arg(title.toHtmlEscaped(), rows.join(QStringLiteral("<br>")));
}

QString Row(const QString& label, const QString& html_value)
{
    return QStringLiteral("%1 %2").arg(label.toHtmlEscaped(), html_value);
}

QString ScriptAddress(const CScript& script)
{
    CTxDestination dest;
    if (!ExtractDestination(script, dest)) return QString::fromStdString(HexStr(script));
    return QString::fromStdString(EncodeDestination(dest));
}

bool ValidApproval(const uint256& consent_hash, const CKeyID& owner, const std::vector<unsigned char>& signature)
{
    std::string error;
    return CHashSigner::VerifyHashCanonical(consent_hash, owner, signature, error);
}

//! The approval `payload` carries for share `index`, when it is one for `consent_hash`
std::optional<std::vector<unsigned char>> EmbeddedApproval(const CProRegTx& payload, const uint256& consent_hash,
                                                           size_t index)
{
    std::vector<unsigned char> signature(payload.vchJoinSigs[index].begin(), payload.vchJoinSigs[index].end());
    if (!ValidApproval(consent_hash, payload.shares[index].keyIDOwner, signature)) return std::nullopt;
    return signature;
}

UniValue ApprovalJson(size_t share_index, const std::vector<unsigned char>& signature)
{
    UniValue entry(UniValue::VOBJ);
    entry.pushKV("shareIndex", static_cast<uint64_t>(share_index));
    entry.pushKV("signature", EncodeBase64(signature));
    return entry;
}

//! The registration in `tx`, when it is a shared one
std::optional<CProRegTx> SharedPayload(const CMutableTransaction& tx)
{
    if (tx.nType != TRANSACTION_PROVIDER_REGISTER) return std::nullopt;
    auto payload{GetTxPayload<CProRegTx>(tx)};
    if (!payload || !payload->IsShared() || payload->vchJoinSigs.size() != payload->shares.size()) return std::nullopt;
    return payload;
}
} // anonymous namespace

SharedMnRegistrationTxDialog::SharedMnRegistrationTxDialog(interfaces::Node& node, WalletModel* wallet_model,
                                                           QWidget* parent) :
    QDialog(parent),
    m_node{node},
    m_wallet_model{wallet_model},
    m_runner{wallet_model ? new MasternodeOperationRunner(node.evo(), wallet_model->wallet(), this) : nullptr}
{
    setObjectName(QStringLiteral("SharedMnRegistrationTxDialog"));
    setWindowTitle(tr("Shared Masternode Registration"));

    auto* layout{new QVBoxLayout(this)};
    layout->setContentsMargins(24, 12, 24, 12);
    layout->setSpacing(GROUP_SPACING);
    layout->addWidget(makePageTitle(tr("Shared masternode registration"), this));
    layout->addWidget(makeHint(tr("A registration prepared with \"protx shared_register_prepare\". Check every term "
                                  "below before you approve it: your approval and your funding commit to exactly "
                                  "this transaction."),
                               this));

    const ScrollBody body{makeScrollBody(this, layout)};
    m_terms = new QLabel(body.container);
    m_terms->setTextFormat(Qt::RichText);
    m_terms->setTextInteractionFlags(Qt::TextSelectableByMouse);
    m_terms->setWordWrap(true);
    m_terms->setAlignment(Qt::AlignTop | Qt::AlignLeft);
    // A wrapped rich-text label asks for a width that grows with the amount of
    // text; the terms wrap to the window instead of widening it
    m_terms->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
    body.layout->addWidget(m_terms);
    body.layout->addWidget(makeBlockTitle(tr("Approvals"), body.container));
    m_board = new SharedMnStatusBoard(body.container);
    m_board->setDisplayUnit(SharedMnDisplayUnit(m_wallet_model));
    body.layout->addWidget(m_board);
    body.layout->addStretch();

    m_status_label = makeHint(QString(), this);
    m_status_label->setTextFormat(Qt::PlainText);
    m_error_label = new QLabel(this);
    m_error_label->setWordWrap(true);
    m_error_label->setTextFormat(Qt::PlainText);
    m_error_label->setStyleSheet(GUIUtil::getThemedStyleQString(GUIUtil::ThemedStyle::TS_ERROR));
    m_error_label->setVisible(false);
    layout->addWidget(m_status_label);
    layout->addWidget(m_error_label);

    m_paste_button = new QPushButton(tr("Paste"), this);
    m_paste_button->setToolTip(tr("Paste approvals from \"protx shared_sign\", or a copy of this registration that "
                                  "has come further"));
    m_copy_approval_button = new QPushButton(tr("Copy Approval"), this);
    m_copy_approval_button->setToolTip(tr("Copy this wallet's approval in the form \"protx shared_sign\" returns; "
                                          "its signatures go into \"protx shared_combine\""));
    m_copy_tx_button = new QPushButton(tr("Copy Transaction"), this);
    m_copy_tx_button->setToolTip(tr("Copy the registration as it stands, to pass it on"));
    m_close_button = new QPushButton(tr("Close"), this);
    m_action_button = new QPushButton(this);
    m_action_button->setDefault(true);
    for (QPushButton* const button : {m_paste_button, m_copy_approval_button, m_copy_tx_button, m_close_button}) {
        SharedMnMakeSecondary(button);
    }
    auto* buttons{new QHBoxLayout()};
    buttons->addWidget(m_paste_button);
    buttons->addWidget(m_copy_approval_button);
    buttons->addWidget(m_copy_tx_button);
    buttons->addStretch();
    buttons->addWidget(m_close_button);
    buttons->addWidget(m_action_button);
    layout->addLayout(buttons);

    connect(m_paste_button, &QPushButton::clicked, this, &SharedMnRegistrationTxDialog::onPaste);
    connect(m_copy_approval_button, &QPushButton::clicked, this, &SharedMnRegistrationTxDialog::copyApproval);
    connect(m_copy_tx_button, &QPushButton::clicked, this, &SharedMnRegistrationTxDialog::copyTransaction);
    connect(m_close_button, &QPushButton::clicked, this, &SharedMnRegistrationTxDialog::reject);
    connect(m_action_button, &QPushButton::clicked, this, &SharedMnRegistrationTxDialog::onAction);

    refresh();
    GUIUtil::disableMacFocusRect(this);
    GUIUtil::updateFonts();
    SharedMnFitWrappedLabels(this);
    SharedMnSizeFromContent(this, /*minimum_width=*/720);
}

SharedMnRegistrationTxDialog::~SharedMnRegistrationTxDialog()
{
    m_destroying = true;
    if (m_runner) m_runner->shutdown();
}

void SharedMnRegistrationTxDialog::reject()
{
    if (m_busy) return;
    QDialog::reject();
}

bool SharedMnRegistrationTxDialog::importText(const QString& text)
{
    if (text.toUtf8().size() > MAX_ENVELOPE_FILE_BYTES) {
        showError(tr("That message is too large to be a shared masternode message."));
        return false;
    }
    showStatus(QString());
    const bool had_tx{m_has_tx};
    QString error;
    bool taken{false};
    const SharedMnImport::Detected detected{SharedMnImport::Detect(text)};
    switch (detected.kind) {
    case SharedMnImport::Kind::RegistrationHex:
        taken = adoptTransaction(text.trimmed(), error);
        break;
    case SharedMnImport::Kind::RpcSigs:
        if (detected.sigKind != QLatin1String("registration")) {
            error = tr("These approvals are for a change to a registered masternode. Open them from the Masternodes "
                       "list.");
            break;
        }
        if (UniValue json; json.read(text.trimmed().toStdString())) {
            taken = absorbApprovals(*SharedMnImport::RpcSignatures(json, "registration"), error);
        }
        break;
    case SharedMnImport::Kind::Session:
    case SharedMnImport::Kind::Sigs:
    case SharedMnImport::Kind::StandbyHex:
        error = tr("This message is not about this registration.");
        break;
    case SharedMnImport::Kind::Unknown:
        error = detected.error;
        break;
    }
    refresh();
    if (!error.isEmpty()) {
        showError(error);
    }
    if (!had_tx && m_has_tx) SharedMnSizeFromContent(this, /*minimum_width=*/720);
    return taken;
}

bool SharedMnRegistrationTxDialog::adoptTransaction(const QString& tx_hex, QString& error)
{
    CMutableTransaction tx;
    if (!DecodeHexTx(tx, tx_hex.toStdString())) {
        error = tr("This is not a valid transaction.");
        return false;
    }
    const auto payload{SharedPayload(tx)};
    if (!payload) {
        error = tr("This transaction is not a shared masternode registration.");
        return false;
    }
    const CTransaction checked{tx};
    TxValidationState state;
    if (CheckTransaction(checked, state) && payload->IsTriviallyValid(state) &&
        CheckInputsHash(checked, *payload, state) && !payload->vchSig.empty()) {
        // The collateral is part of a shared registration, so its payload carries no signature of its own
        state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-protx-sig");
    }
    if (!state.IsValid()) {
        error = tr("The network would reject this registration (%1). Ask whoever prepared it for a new one.")
                    .arg(QString::fromStdString(state.GetRejectReason()));
        return false;
    }
    const uint32_t collateral_index{payload->collateralOutpoint.n};
    bool collateral_ok{collateral_index < tx.vout.size() &&
                       tx.vout[collateral_index].nValue == GetMnType(payload->nType).collat_amount};
    for (uint32_t i = 0; i < tx.vout.size(); ++i) {
        // The template script is valid only on the output the terms name, as consensus requires
        if (IsSharedCollateralScript(tx.vout[i].scriptPubKey) != (i == collateral_index)) collateral_ok = false;
    }
    if (!collateral_ok) {
        error = tr("This registration does not pay the shared collateral to exactly the output its terms name. Ask "
                   "whoever prepared it for a new one.");
        return false;
    }
    const uint256 consent_hash{payload->MakeSharedRegConsentHash(checked)};
    if (m_has_tx && consent_hash != m_consent_hash) {
        error = tr("This is a different registration, or one whose terms or funding changed. Approvals given for one "
                   "never apply to the other; open it in a window of its own.");
        return false;
    }

    std::map<size_t, std::vector<unsigned char>> embedded;
    for (size_t i = 0; i < payload->shares.size(); ++i) {
        if (auto signature{EmbeddedApproval(*payload, consent_hash, i)}) embedded.emplace(i, std::move(*signature));
    }
    const bool their_combined{embedded.size() == payload->shares.size()};

    if (!m_has_tx || (their_combined && !combined())) {
        m_tx = tx;
        m_payload = *payload;
        m_consent_hash = consent_hash;
        m_has_tx = true;
    } else if (their_combined && tx.vExtraPayload != m_tx.vExtraPayload) {
        error = tr("This copy differs from the registration here in details its approvals do not cover. Keep the one "
                   "here and ask whoever sent it for a fresh copy.");
        return false;
    } else if (their_combined) {
        // Two copies of one combined registration, each carrying the funding
        // signatures somebody else added: keep every complete one. Inputs and
        // payload are identical, so each signature applies to either copy.
        for (size_t i = 0; i < m_tx.vin.size(); ++i) {
            const CScript& theirs{tx.vin[i].scriptSig};
            CScript& ours{m_tx.vin[i].scriptSig};
            if (theirs.empty() || theirs == ours) continue;
            // Without the coin to judge either script by, the latest copy wins,
            // so a bad script can always be replaced by pasting a good one
            const std::optional<bool> ours_valid{scriptVerifies(m_tx, i)};
            if (ours.empty() || !ours_valid) {
                ours = theirs;
                continue;
            }
            if (*ours_valid) continue;
            CScript previous{std::exchange(ours, theirs)};
            if (!scriptVerifies(m_tx, i).value_or(false)) ours = std::move(previous);
        }
    }
    for (auto& [index, signature] : embedded) {
        m_approvals.try_emplace(index, std::move(signature));
    }
    combineIfComplete();
    showStatus(tr("Received the registration · %1 of %2 approved").arg(m_approvals.size()).arg(m_payload.shares.size()));
    return true;
}

bool SharedMnRegistrationTxDialog::absorbApprovals(const UniValue& entries, QString& error)
{
    if (!m_has_tx) {
        error = tr("Paste the registration itself before pasting approvals.");
        return false;
    }
    QStringList problems;
    int absorbed{0};
    for (const UniValue& entry : entries.getValues()) {
        if (!entry.isObject() || !entry.find_value("shareIndex").isNum() || !entry.find_value("signature").isStr()) {
            problems << tr("An approval is missing its share number or its signature.");
            continue;
        }
        int64_t index{-1};
        try {
            index = entry.find_value("shareIndex").getInt<int64_t>();
        } catch (const std::exception&) {
            problems << tr("An approval has an unreadable share number.");
            continue;
        }
        if (index < 0 || static_cast<size_t>(index) >= m_payload.shares.size()) {
            problems << tr("An approval names share index %1, which this registration does not have.")
                            .arg(QString::fromStdString(entry.find_value("shareIndex").getValStr()));
            continue;
        }
        const auto signature{DecodeBase64(entry.find_value("signature").get_str())};
        if (!signature || !ValidApproval(m_consent_hash, m_payload.shares[index].keyIDOwner, *signature)) {
            problems << tr("The approval for share %1 does not match this registration. It was made for different "
                           "terms; ask its owner to approve this one.")
                            .arg(index + 1);
            continue;
        }
        if (const auto it{m_approvals.find(index)}; it != m_approvals.end()) {
            // A deterministic signature over the same digest is a harmless re-import
            if (it->second != *signature) {
                problems << tr("Share %1 already has a different approval.").arg(index + 1);
            }
            continue;
        }
        m_approvals.emplace(index, *signature);
        ++absorbed;
    }
    combineIfComplete();
    error = problems.join(QLatin1Char('\n'));
    if (absorbed > 0) {
        showStatus(tr("Received %1 · %2 of %3 approved")
                       .arg(SharedMnPlural(absorbed, QT_TRANSLATE_NOOP("MnShareSession", "1 approval"),
                                           QT_TRANSLATE_NOOP("MnShareSession", "%1 approvals")))
                       .arg(m_approvals.size())
                       .arg(m_payload.shares.size()));
    } else if (problems.isEmpty()) {
        showStatus(tr("Already received · %1 of %2 approved").arg(m_approvals.size()).arg(m_payload.shares.size()));
    }
    return absorbed > 0;
}

void SharedMnRegistrationTxDialog::combineIfComplete()
{
    if (combined() || m_approvals.size() != m_payload.shares.size()) return;
    // What "protx shared_combine" does to a registration: put the approvals
    // into the payload. The consent digest does not cover them, so every
    // approval still verifies afterwards.
    for (const auto& [index, signature] : m_approvals) {
        std::copy(signature.begin(), signature.end(), m_payload.vchJoinSigs[index].begin());
    }
    SetTxPayload(m_tx, m_payload);
}

bool SharedMnRegistrationTxDialog::combined() const
{
    if (!m_has_tx) return false;
    for (size_t i = 0; i < m_payload.shares.size(); ++i) {
        if (!EmbeddedApproval(m_payload, m_consent_hash, i)) return false;
    }
    return true;
}

std::optional<CTxOut> SharedMnRegistrationTxDialog::unspentCoin(const COutPoint& outpoint) const
{
    std::optional<interfaces::WalletTxOut> wallet_coin;
    if (m_wallet_model != nullptr) {
        const std::vector<interfaces::WalletTxOut> coins{m_wallet_model->wallet().getCoins({outpoint})};
        if (!coins.empty() && !coins.front().txout.IsNull()) wallet_coin = coins.front();
    }
    // The wallet knows of spends in the mempool, which the UTXO set does not
    if (wallet_coin && wallet_coin->is_spent) return std::nullopt;
    if (const auto coin{m_node.getUnspentOutput(outpoint)}) return coin->out;
    // Only the wallet sees a coin that is not confirmed yet
    if (wallet_coin && wallet_coin->depth_in_main_chain == 0) return wallet_coin->txout;
    return std::nullopt;
}

std::optional<bool> SharedMnRegistrationTxDialog::scriptVerifies(const CMutableTransaction& tx, size_t index) const
{
    const auto coin{unspentCoin(tx.vin[index].prevout)};
    if (!coin) return std::nullopt;
    return VerifyScript(tx.vin[index].scriptSig, coin->scriptPubKey, STANDARD_SCRIPT_VERIFY_FLAGS,
                        MutableTransactionSignatureChecker(&tx, index, coin->nValue, MissingDataBehavior::FAIL));
}

bool SharedMnRegistrationTxDialog::inputSigned(size_t index) const
{
    if (m_tx.vin[index].scriptSig.empty()) return false;
    // A coin this node cannot see is left to the network to judge at broadcast
    return scriptVerifies(m_tx, index).value_or(true);
}

int SharedMnRegistrationTxDialog::unsignedInputCount() const
{
    int count{0};
    for (size_t i = 0; i < m_tx.vin.size(); ++i) {
        if (!inputSigned(i)) ++count;
    }
    return count;
}

std::vector<size_t> SharedMnRegistrationTxDialog::ownShares() const
{
    std::vector<size_t> ret;
    for (size_t i = 0; i < m_payload.shares.size(); ++i) {
        const CCollateralShare& share{m_payload.shares[i]};
        if (SharedMnWalletOwnsShare(m_wallet_model,
                                    {share.amount, share.scriptRefund, share.scriptReward, share.keyIDOwner})) {
            ret.push_back(i);
        }
    }
    return ret;
}

bool SharedMnRegistrationTxDialog::ownSharesApproved() const
{
    const std::vector<size_t> own{ownShares()};
    return std::all_of(own.begin(), own.end(), [this](size_t index) { return m_approvals.count(index) > 0; });
}

QStringList SharedMnRegistrationTxDialog::foreignPayouts(size_t index) const
{
    QStringList warnings;
    if (m_wallet_model == nullptr) return warnings;
    const CCollateralShare& share{m_payload.shares[index]};
    const auto foreign = [this](const CScript& script) {
        return !script.empty() && !m_wallet_model->wallet().isSpendable(script);
    };
    if (foreign(share.scriptRefund)) {
        warnings << tr("Share %1 carries your owner key, but its refund goes to %2, which is not in this wallet.")
                        .arg(index + 1)
                        .arg(ScriptAddress(share.scriptRefund));
    }
    if (foreign(share.scriptReward)) {
        warnings << tr("Share %1 carries your owner key, but its rewards go to %2, which is not in this wallet.")
                        .arg(index + 1)
                        .arg(ScriptAddress(share.scriptReward));
    }
    return warnings;
}

QStringList SharedMnRegistrationTxDialog::foreignPayouts() const
{
    QStringList warnings;
    for (const size_t index : ownShares()) {
        warnings << foreignPayouts(index);
    }
    return warnings;
}

SharedMnRegistrationTxDialog::OwnFunding SharedMnRegistrationTxDialog::ownFunding() const
{
    OwnFunding funding;
    if (m_wallet_model == nullptr) return funding;
    interfaces::Wallet& wallet{m_wallet_model->wallet()};
    for (size_t i = 0; i < m_tx.vin.size(); ++i) {
        const CTxIn& in{m_tx.vin[i]};
        // What signing would sign: unspent coins one of this wallet's keys can
        // spend. The wallet can list a coin next to an unconfirmed spend of it,
        // so the total stops just past the money supply.
        const auto txout{unspentCoin(in.prevout)};
        if (!txout || !wallet.isSpendable(txout->scriptPubKey)) continue;
        funding.spent = MoneyRange(funding.spent) && MoneyRange(txout->nValue) ? funding.spent + txout->nValue
                                                                               : MAX_MONEY + 1;
        ++funding.inputs;
        if (!inputSigned(i)) funding.unsigned_inputs.insert(i);
    }
    for (size_t i = 0; i < m_tx.vout.size(); ++i) {
        if (i == m_payload.collateralOutpoint.n) continue;
        if (wallet.isSpendable(m_tx.vout[i].scriptPubKey)) funding.change += m_tx.vout[i].nValue;
    }
    return funding;
}

QString SharedMnRegistrationTxDialog::fundingRefusal() const { return fundingRefusal(ownFunding()); }

QString SharedMnRegistrationTxDialog::fundingRefusal(const OwnFunding& funding) const
{
    const std::vector<size_t> own{ownShares()};
    if (own.empty()) {
        return tr("None of the shares in this registration has its owner key in this wallet, so nothing here says "
                  "what this wallet's coins pay for. Do not fund it: ask whoever prepared it to put your share in "
                  "the table.");
    }
    if (!MoneyRange(funding.spent)) {
        return tr("This wallet counts more coins going into this transaction than can exist, so its records of "
                  "these coins conflict and what it spends cannot be checked. Do not sign it.");
    }
    CAmount own_total{0};
    for (const size_t index : own) {
        own_total += m_payload.shares[index].amount;
    }
    // The change output a wallet leaves out when the remainder is dust goes to the fee instead
    const CTxOut probe{0, GetScriptForDestination(PKHash{CKeyID{}})};
    const CAmount allowance{MAX_EXPECTED_FUNDING_FEE + GetDustThreshold(probe, m_node.getDustRelayFee())};
    if (funding.spent - funding.change <= own_total + allowance) return {};
    const auto unit{SharedMnDisplayUnit(m_wallet_model)};
    return tr("This transaction spends %1 of this wallet's coins for %2 of shares, but returns only %3 of change to "
              "this wallet. Do not sign it; ask whoever prepared it for a new transaction.")
        .arg(SharedMnFormatAmount(unit, funding.spent), SharedMnFormatAmount(unit, own_total),
             SharedMnFormatAmount(unit, funding.change));
}

SharedMnRegistrationTxDialog::Step SharedMnRegistrationTxDialog::step() const
{
    if (!m_sent_txid.isEmpty()) return Step::Sent;
    if (!combined()) return ownSharesApproved() ? Step::WaitApproval : Step::Approve;
    if (unsignedInputCount() == 0) return Step::Broadcast;
    return ownFunding().unsigned_inputs.empty() ? Step::WaitFunding : Step::SignFunding;
}

void SharedMnRegistrationTxDialog::onPaste() { importText(QApplication::clipboard()->text()); }

void SharedMnRegistrationTxDialog::onAction()
{
    if (m_busy || !m_has_tx) return;
    showStatus(QString());
    switch (step()) {
    case Step::Approve:
        approve();
        return;
    case Step::SignFunding: {
        QString error;
        const bool signed_inputs{signFunding(error)};
        refresh();
        if (!signed_inputs) showError(error);
        return;
    }
    case Step::Broadcast:
        broadcast();
        return;
    case Step::WaitApproval:
    case Step::WaitFunding:
    case Step::Sent:
        return;
    }
}

void SharedMnRegistrationTxDialog::approve()
{
    if (m_runner == nullptr || m_wallet_model->wallet().privateKeysDisabled()) {
        showError(tr("This wallet is watch-only and cannot sign."));
        return;
    }
    if (const QStringList warnings{foreignPayouts()}; !warnings.isEmpty()) {
        const QString question{tr("%1\n\nApprove only if that address is yours, for example on a hardware wallet. "
                                  "Approve anyway?")
                                   .arg(warnings.join(QLatin1Char('\n')))};
        if (QMessageBox::warning(this, tr("Approve"), question, QMessageBox::Yes | QMessageBox::Cancel,
                                 QMessageBox::Cancel) != QMessageBox::Yes) {
            return;
        }
    }
    auto unlock{std::make_shared<WalletModel::UnlockContext>(m_wallet_model->requestUnlock())};
    if (!unlock->isValid()) {
        showError(tr("Approving failed: %1").arg(tr("the wallet stayed locked.")));
        return;
    }
    interfaces::SharedSignRequest request;
    request.tx = MakeTransactionRef(m_tx);
    setBusy(true);
    const bool started{
        m_runner->signShared(std::move(request), [this, unlock](MasternodeOperationRunner::SharedSigningResult result) mutable {
            unlock.reset();
            if (m_destroying) return;
            setBusy(false);
            if (const auto* error{std::get_if<interfaces::ProviderTxError>(&result)}) {
                refresh();
                showError(tr("Approving failed: %1").arg(MasternodeOperationRunner::errorText(*error)));
                return;
            }
            UniValue entries(UniValue::VARR);
            for (const auto& signature : std::get<interfaces::SharedSignResult>(result).signatures) {
                entries.push_back(ApprovalJson(signature.share_index, signature.signature));
            }
            QString error;
            absorbApprovals(entries, error);
            refresh();
            if (!error.isEmpty()) {
                showError(error);
            } else if (!combined()) {
                showStatus(tr("Approved. Press \"Copy Approval\" and send it to whoever collects the approvals."));
            }
        })};
    if (!started) {
        setBusy(false);
        showError(tr("Approving failed: %1").arg(tr("another operation is still running.")));
    }
}

bool SharedMnRegistrationTxDialog::signFunding(QString& error)
{
    if (m_wallet_model == nullptr || m_wallet_model->wallet().privateKeysDisabled()) {
        error = tr("This wallet is watch-only and cannot sign.");
        return false;
    }
    // Signing covers every input this wallet can sign, so the check of what
    // those coins pay for comes before the wallet is even unlocked. The same
    // snapshot bounds which inputs the signed result may touch.
    const OwnFunding funding{ownFunding()};
    if (const QString refusal{fundingRefusal(funding)}; !refusal.isEmpty()) {
        error = refusal;
        return false;
    }
    const auto unit{SharedMnDisplayUnit(m_wallet_model)};
    QStringList question{foreignPayouts()};
    question << tr("Sign %1 of this wallet's coins into this registration? %2 goes in and %3 comes back as change.")
                    .arg(SharedMnPlural(static_cast<int>(funding.unsigned_inputs.size()),
                                        QT_TRANSLATE_NOOP("MnShareSession", "1 input"),
                                        QT_TRANSLATE_NOOP("MnShareSession", "%1 inputs")),
                         SharedMnFormatAmount(unit, funding.spent), SharedMnFormatAmount(unit, funding.change));
    if (QMessageBox::question(this, tr("Sign funding"), question.join(QStringLiteral("\n\n")),
                              QMessageBox::Yes | QMessageBox::Cancel, QMessageBox::Cancel) != QMessageBox::Yes) {
        return true;
    }
    const WalletModel::UnlockContext unlock{m_wallet_model->requestUnlock()};
    if (!unlock.isValid()) {
        error = tr("Signing failed: %1").arg(tr("the wallet stayed locked."));
        return false;
    }
    const auto signed_result{m_wallet_model->wallet().signTransaction(m_tx)};
    if (!signed_result) {
        error = tr("Signing failed: %1").arg(QString::fromStdString(util::ErrorString(signed_result).translated));
        return false;
    }
    CMutableTransaction signed_tx{*signed_result->tx};
    // Signing must only have added scriptSigs; the result is still the
    // registration everyone approved
    CMutableTransaction unsigned_copy{signed_tx};
    for (size_t i = 0; i < unsigned_copy.vin.size() && i < m_tx.vin.size(); ++i) {
        unsigned_copy.vin[i].scriptSig = m_tx.vin[i].scriptSig;
    }
    if (unsigned_copy.vin.size() != m_tx.vin.size() ||
        CTransaction(unsigned_copy).GetHash() != CTransaction(m_tx).GetHash()) {
        error = tr("The signed transaction is not the one you reviewed. Do not use it.");
        return false;
    }
    bool signed_reviewed{false};
    for (size_t i = 0; i < m_tx.vin.size(); ++i) {
        if (signed_tx.vin[i].scriptSig == m_tx.vin[i].scriptSig) continue;
        if (funding.unsigned_inputs.count(i) == 0) {
            // The signer rewrites a script it cannot complete; only one that
            // now spends the coin is an authorization this review did not count
            if (scriptVerifies(signed_tx, i) == false) {
                signed_tx.vin[i].scriptSig = m_tx.vin[i].scriptSig;
                continue;
            }
            error = tr("The wallet signed an input this review did not count. Close this window and review the "
                       "registration again.");
            return false;
        }
        signed_reviewed = true;
    }
    if (!signed_reviewed) {
        QStringList reasons;
        for (const bilingual_str& reason : signed_result->errors) {
            reasons << QString::fromStdString(reason.translated);
        }
        error = tr("Signing failed: %1")
                    .arg(reasons.isEmpty()
                             ? tr("the wallet could not sign any of its inputs; they may already be spent.")
                             : reasons.join(QLatin1Char(' ')));
        return false;
    }
    m_tx = signed_tx;
    showStatus(unsignedInputCount() == 0
                   ? tr("Every funding input is signed. Press \"Broadcast\" to send the registration.")
                   : tr("Signed. Press \"Copy Transaction\" and pass it on to whoever signs the next inputs."));
    return true;
}

void SharedMnRegistrationTxDialog::broadcast()
{
    const CTransactionRef tx{MakeTransactionRef(m_tx)};
    if (const QString error{SharedMnBroadcast(m_node, tx)}; !error.isEmpty()) {
        refresh();
        showError(tr("Broadcast failed: %1").arg(error));
        return;
    }
    m_sent_txid = QString::fromStdString(tx->GetHash().ToString());
    refresh();
    showStatus(tr("The registration was sent. Transaction: %1").arg(m_sent_txid));
}

void SharedMnRegistrationTxDialog::copyApproval()
{
    UniValue signatures(UniValue::VARR);
    for (const size_t index : ownShares()) {
        const auto it{m_approvals.find(index)};
        if (it == m_approvals.end()) continue;
        signatures.push_back(ApprovalJson(index, it->second));
    }
    UniValue json(UniValue::VOBJ);
    json.pushKV("type", "registration");
    json.pushKV("terms", m_payload.ToJson());
    json.pushKV("signatures", signatures);
    GUIUtil::setClipboard(QString::fromStdString(json.write(/*prettyIndent=*/2)));
    showStatus(tr("Copied this wallet's approval."));
}

void SharedMnRegistrationTxDialog::copyTransaction()
{
    GUIUtil::setClipboard(QString::fromStdString(EncodeHexTx(CTransaction(m_tx))));
    showStatus(tr("Copied the registration transaction."));
}

QString SharedMnRegistrationTxDialog::termsHtml() const
{
    if (!m_has_tx) return {};
    const auto unit{SharedMnDisplayUnit(m_wallet_model)};
    const auto in_wallet = [this](const CScript& script) {
        return m_wallet_model != nullptr && m_wallet_model->wallet().isSpendable(script);
    };
    const auto address = [&](const CScript& script) {
        QString html{ScriptAddress(script).toHtmlEscaped()};
        if (in_wallet(script)) html += QStringLiteral(" <i>%1</i>").arg(tr("✓ in this wallet").toHtmlEscaped());
        return html;
    };
    const std::vector<size_t> own{ownShares()};
    CAmount total{0};
    for (const auto& share : m_payload.shares) {
        total += share.amount;
    }

    QStringList cards;

    QStringList participants;
    for (size_t i = 0; i < m_payload.shares.size(); ++i) {
        const CCollateralShare& share{m_payload.shares[i]};
        const bool yours{std::find(own.begin(), own.end(), i) != own.end()};
        QString heading{tr("Share %1 — %2 (%3%)")
                            .arg(i + 1)
                            .arg(SharedMnFormatAmount(unit, share.amount))
                            .arg(QString::number(100.0 * static_cast<double>(share.amount) /
                                                     static_cast<double>(std::max<CAmount>(total, 1)),
                                                 'f', 1))
                            .toHtmlEscaped()};
        if (yours) heading = QStringLiteral("<b>%1 %2</b>").arg(heading, tr("(you)").toHtmlEscaped());
        participants << heading;
        participants << Row(tr("Owner:"), address(GetScriptForDestination(PKHash(share.keyIDOwner))));
        participants << Row(tr("Refund:"), address(share.scriptRefund));
        participants << Row(tr("Reward:"), share.scriptReward.empty() ? tr("same as refund").toHtmlEscaped()
                                                                      : address(share.scriptReward));
        if (yours) {
            for (const QString& warning : foreignPayouts(i)) {
                participants << QStringLiteral("<b>%1</b>").arg(QStringLiteral("⚠ ") + warning.toHtmlEscaped());
            }
        }
    }
    cards << Card(tr("Participants"), participants);

    QStringList masternode;
    const auto endpoints = [this](NetInfoPurpose purpose) {
        QStringList list;
        if (m_payload.netInfo) {
            for (const NetInfoEntry& entry : m_payload.netInfo->GetEntries(purpose)) {
                list << QString::fromStdString(entry.ToStringAddrPort());
            }
        }
        return list.isEmpty() ? tr("Not set — set later with a service update").toHtmlEscaped()
                              : list.join(QStringLiteral(", ")).toHtmlEscaped();
    };
    const bool evo{m_payload.nType == MnType::Evo};
    masternode << Row(tr("Type:"), (evo ? tr("Evolution masternode") : tr("Regular")).toHtmlEscaped());
    if (evo) {
        masternode << Row(tr("Core P2P:"), endpoints(NetInfoPurpose::CORE_P2P));
        masternode << Row(tr("Platform P2P:"), endpoints(NetInfoPurpose::PLATFORM_P2P));
        masternode << Row(tr("Platform HTTPS:"), endpoints(NetInfoPurpose::PLATFORM_HTTPS));
        masternode << Row(tr("Platform node ID:"),
                          QString::fromStdString(m_payload.platformNodeID.ToString()).toHtmlEscaped());
    } else {
        masternode << Row(tr("Service:"), endpoints(NetInfoPurpose::CORE_P2P));
    }
    masternode << Row(tr("Operator key:"),
                      chunked(QString::fromStdString(m_payload.pubKeyOperator.Get().ToString())).toHtmlEscaped());
    masternode << Row(tr("Voting address:"), address(GetScriptForDestination(PKHash(m_payload.keyIDVoting))));
    masternode << Row(tr("Operator reward:"),
                      QStringLiteral("%1%").arg(QString::number(m_payload.nOperatorReward / 100.0, 'f', 2)));
    cards << Card(tr("Masternode"), masternode);

    QStringList exit_terms;
    exit_terms << Row(tr("Early period:"), tr("%1 blocks (%2)")
                                               .arg(m_payload.nEarlyPeriodBlocks)
                                               .arg(MnShareSession::HumanEarlyPeriod(m_payload.nEarlyPeriodBlocks))
                                               .toHtmlEscaped());
    exit_terms << Row(tr("Early-exit penalty:"), SharedMnFormatAmount(unit, m_payload.nEarlyPenalty).toHtmlEscaped());
    if (m_payload.nEarlyPenalty == 0) {
        exit_terms << QStringLiteral("<b>%1</b>")
                          .arg(tr("⚠ There is no early-exit penalty: any participant can force an early exit at no "
                                  "cost beyond the transaction fee.")
                                   .toHtmlEscaped());
    }
    cards << Card(tr("Exit terms"), exit_terms);

    QStringList funding;
    const OwnFunding own_funding{ownFunding()};
    if (m_wallet_model != nullptr) {
        funding << Row(tr("This wallet pays:"),
                       own_funding.inputs == 0
                           ? tr("nothing").toHtmlEscaped()
                           : tr("%1 (%2 in, %3 change back)")
                                 .arg(SharedMnFormatAmount(unit, own_funding.spent - own_funding.change),
                                      SharedMnFormatAmount(unit, own_funding.spent),
                                      SharedMnFormatAmount(unit, own_funding.change))
                                 .toHtmlEscaped());
    }
    funding << Row(tr("Inputs:"), tr("%1, %2 signed")
                                      .arg(SharedMnPlural(static_cast<qint64>(m_tx.vin.size()),
                                                          QT_TRANSLATE_NOOP("MnShareSession", "1 input"),
                                                          QT_TRANSLATE_NOOP("MnShareSession", "%1 inputs")))
                                      .arg(static_cast<int>(m_tx.vin.size()) - unsignedInputCount())
                                      .toHtmlEscaped());
    QStringList outputs;
    for (size_t i = 0; i < m_tx.vout.size(); ++i) {
        const CTxOut& out{m_tx.vout[i]};
        const QString what{i == m_payload.collateralOutpoint.n ? tr("shared collateral").toHtmlEscaped()
                                                               : address(out.scriptPubKey)};
        outputs << QStringLiteral("#%1 %2 → %3").arg(i).arg(SharedMnFormatAmount(unit, out.nValue).toHtmlEscaped(), what);
    }
    funding << Row(tr("Outputs:"), outputs.join(QStringLiteral("<br>")));
    const bool lock_time_applies{m_tx.nLockTime != 0 && std::any_of(m_tx.vin.begin(), m_tx.vin.end(), [](const CTxIn& in) {
                                     return in.nSequence != CTxIn::SEQUENCE_FINAL;
                                 })};
    if (lock_time_applies) {
        funding << QStringLiteral("<b>%1</b>")
                       .arg(tr("⚠ This transaction carries a lock time (%1); it cannot confirm before that block "
                               "height or time.")
                                .arg(m_tx.nLockTime)
                                .toHtmlEscaped());
    }
    if (std::any_of(m_tx.vin.begin(), m_tx.vin.end(),
                    [](const CTxIn& in) { return !(in.nSequence & CTxIn::SEQUENCE_LOCKTIME_DISABLE_FLAG); })) {
        funding << QStringLiteral("<b>%1</b>")
                       .arg(tr("⚠ An input carries a relative lock; the transaction cannot confirm until that "
                               "input's coin is old enough.")
                                .toHtmlEscaped());
    }
    cards << Card(tr("Funding"), funding);

    return cards.join(QString());
}

void SharedMnRegistrationTxDialog::refresh()
{
    m_terms->setText(termsHtml());

    std::vector<SharedMnStatusBoard::Row> rows;
    rows.reserve(m_payload.shares.size());
    for (size_t i = 0; i < m_payload.shares.size(); ++i) {
        rows.push_back({tr("Share %1").arg(i + 1), m_payload.shares[i].amount, QString()});
    }
    m_board->setColumns({tr("Approved")});
    m_board->setShares(rows);
    const std::vector<size_t> own{ownShares()};
    m_board->setYouRow(own.empty() ? -1 : static_cast<int>(own.front()));
    for (const auto& [index, signature] : m_approvals) {
        m_board->setCell(static_cast<int>(index), 0, SharedMnStatusBoard::State::Done);
    }
    m_board->setSummary(m_has_tx ? tr("%1 of %2 approved").arg(m_approvals.size()).arg(m_payload.shares.size())
                                 : QString());

    const bool can_sign{m_wallet_model != nullptr && !m_wallet_model->wallet().privateKeysDisabled()};
    const Step current{m_has_tx ? step() : Step::WaitApproval};
    QString action_text;
    QString action_tip;
    bool action_enabled{m_has_tx && !m_busy};
    switch (current) {
    case Step::Approve:
        action_text = tr("Approve");
        action_enabled &= can_sign;
        break;
    case Step::WaitApproval:
        action_text = tr("Waiting for Approvals");
        action_tip = tr("Paste the other participants' approvals, or send yours to whoever collects them.");
        action_enabled = false;
        break;
    case Step::SignFunding:
        action_text = tr("Sign Funding");
        action_enabled &= can_sign;
        action_tip = fundingRefusal();
        break;
    case Step::WaitFunding:
        action_text = tr("Waiting for Funding");
        action_tip = tr("Pass the transaction on to the participants whose inputs are still unsigned.");
        action_enabled = false;
        break;
    case Step::Broadcast:
        action_text = tr("Broadcast");
        break;
    case Step::Sent:
        action_text = tr("Sent");
        action_enabled = false;
        break;
    }
    m_action_button->setText(action_text);
    m_action_button->setToolTip(action_tip);
    m_action_button->setEnabled(action_enabled);

    bool own_approved{false};
    for (const size_t index : own) {
        own_approved |= m_approvals.count(index) > 0;
    }
    m_copy_approval_button->setEnabled(!m_busy && own_approved);
    m_copy_tx_button->setEnabled(!m_busy && m_has_tx);
    m_paste_button->setEnabled(!m_busy && current != Step::Sent);
    m_close_button->setEnabled(!m_busy);
    showError(QString());
}

void SharedMnRegistrationTxDialog::showStatus(const QString& text) { m_status_label->setText(text); }

void SharedMnRegistrationTxDialog::showError(const QString& text)
{
    m_error_label->setText(text);
    m_error_label->setVisible(!text.isEmpty());
}

void SharedMnRegistrationTxDialog::setBusy(bool busy)
{
    m_busy = busy;
    refresh();
}
