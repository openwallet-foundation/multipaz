import SwiftUI

private struct PassphrasePromptDialogData: Identifiable, Equatable {
    let id = UUID()
    let state: PromptDialogModelDialogShownState<PassphrasePromptDialogModel.PassphraseRequest, NSString>
}

struct PassphrasePromptDialog: View {
    let model: PassphrasePromptDialogModel
    let toHumanReadable: @MainActor (Reason, PassphraseConstraints?) async -> ReasonHumanReadable

    @State private var data: PassphrasePromptDialogData? = nil
    @State private var humanReadableReason: ReasonHumanReadable? = nil
    
    init(
        model: PassphrasePromptDialogModel,
        toHumanReadable: @escaping @MainActor (Reason, PassphraseConstraints?) async -> ReasonHumanReadable
    ) {
        self.model = model
        self.toHumanReadable = toHumanReadable
    }
    
    var body: some View {
        VStack {}
        .task {
            for await state in model.dialogState {
                if state is PromptDialogModelNoDialogState<PassphrasePromptDialogModel.PassphraseRequest, NSString> {
                    data = nil
                } else if let shownState = state as?
                    PromptDialogModelDialogShownState<PassphrasePromptDialogModel.PassphraseRequest, NSString> {
                    data = PassphrasePromptDialogData(state: shownState)
                }
            }
        }
        .onChange(of: data) { oldValue, newValue in
            if newValue == nil {
                oldValue?.state.resultChannel.close(cause: PromptDismissedException())
            }
        }
        .task(id: data?.id) {
            if let data, let params = data.state.parameters {
                humanReadableReason = await toHumanReadable(
                    params.reason,
                    params.passphraseConstraints
                )
            } else {
                humanReadableReason = nil
            }
        }
        .sheet(item: $data) { data in
            SmartSheet(maxHeight: .infinity) {
                HStack {
                    Spacer()
                    Button {
                        data.state.resultChannel.close(cause: PromptDismissedException())
                        self.data = nil
                    } label: {
                        Image(systemName: "xmark")
                            .font(.title2)
                            .foregroundStyle(.black)
                            .padding()
                    }
                }
            } content: {
                if let humanReadableReason, let params = data.state.parameters {
                    PassphraseInputView(
                        title: humanReadableReason.title,
                        subtitle: humanReadableReason.subtitle,
                        constraints: params.passphraseConstraints,
                    passphraseEvaluator: { enteredPassphrase in
                        guard let evaluator = params.passphraseEvaluator else {
                            return nil
                        }
                        let evaluation = try? await evaluator.invoke(p1: enteredPassphrase)
                        let kfType = if params.passphraseConstraints.requireNumerical {
                            "PIN"
                        } else {
                            "passphrase"
                        }
                        if (evaluation is PassphraseEvaluation.OK) {
                            return nil
                        } else if (evaluation is PassphraseEvaluation.TooManyAttempts) {
                            data.state.resultChannel.close(cause: PromptDismissedException())
                            self.data = nil
                            return "Too many attempts"
                        } else if (evaluation is PassphraseEvaluation.TryAgain) {
                            return "Wrong \(kfType), try again"
                        } else if let remainingEval = evaluation as? PassphraseEvaluation.TryAgainAttemptsRemain {
                            let remaining = remainingEval.remainingAttempts
                            if remaining > 1 {
                                return "Wrong \(kfType), try again, \(remaining) attempts left"
                            } else {
                                return "Wrong \(kfType), try again, \(remaining) attempt left"
                            }
                        }
                        assertionFailure("Shouldn't get here, evaluation: \(String(describing: evaluation))")
                        return nil
                    },
                    onSuccess: { enteredPassphrase in
                        Task {
                            try? await data.state.resultChannel.send(element: enteredPassphrase)
                            self.data = nil
                        }
                    }
                    )
                }
            } footer: { isAtBottom, scrollDown in
            }
            .presentationDragIndicator(.hidden)
        }
    }
}
