// The same ids, texts and behavior as ../web, so that both run the same flows. One file, so that
// `swiftc` builds it without an Xcode project.
import SwiftUI

@main
struct ParityApp: App {
    var body: some Scene {
        WindowGroup { ParityView() }
    }
}

private struct ParityView: View {
    @State private var order = Self.nextOrder()
    @State private var item = "No item"
    @State private var isWelcome = true
    @State private var text = ""
    @State private var submitted = ""
    @State private var holdStatus = "Not held"
    @State private var doubleStatus = "Not doubled"
    @State private var count = 0
    @State private var loadStatus = "Idle"
    @State private var tries = 0
    @State private var swipeStatus = "Not swiped"

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 8) {
                line("Déjà parity", "title")
                line("Order \(order)", "order")
                line(item, "item")
                if isWelcome {
                    HStack {
                        Text("Welcome back")
                        Button("Dismiss") { isWelcome = false }.accessibilityIdentifier("dismiss")
                    }
                }
                TextField("Field", text: $text)
                    .textFieldStyle(.roundedBorder)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .keyboardType(.asciiCapable)
                    .onSubmit { submitted = text }
                    .accessibilityIdentifier("field")
                line("Typed: \(text)", "typed")
                line("Submitted: \(submitted)", "submitted")
                line("Code 4711", "copy_source")
                HStack {
                    Text("Hold me")
                        .foregroundStyle(.blue)
                        .onLongPressGesture(minimumDuration: 0.4) { holdStatus = "Held" }
                        .accessibilityIdentifier("hold")
                    line(holdStatus, "hold_status")
                }
                HStack {
                    Text("Double me")
                        .foregroundStyle(.blue)
                        .onTapGesture(count: 2) { doubleStatus = "Doubled" }
                        .accessibilityIdentifier("double")
                    line(doubleStatus, "double_status")
                }
                HStack {
                    Button("Add one") { count += 1 }.accessibilityIdentifier("increment")
                    line("Count: \(count)", "count")
                }
                HStack {
                    Button("Load") {
                        loadStatus = "Loading"
                        DispatchQueue.main.asyncAfter(deadline: .now() + 1.2) { loadStatus = "Loaded" }
                    }
                    .accessibilityIdentifier("load")
                    line(loadStatus, "load_status")
                }
                HStack {
                    Button("Try") { tries += 1 }.accessibilityIdentifier("unstable")
                    line(["Not tried", "Not yet"].indices.contains(tries) ? ["Not tried", "Not yet"][tries] : "Worked", "unstable_status")
                }
                Text("Swipe area")
                    .frame(width: 320, height: 60)
                    .background(Color.blue.opacity(0.1))
                    .gesture(DragGesture(minimumDistance: 20).onEnded { drag in
                        if drag.translation.width < -20 { swipeStatus = "Swiped" }
                    })
                    .accessibilityIdentifier("carousel")
                line(swipeStatus, "swipe_status")
                ForEach(1...30, id: \.self) { row in
                    Text("Row \(row)").frame(height: 60)
                }
                line("The very end", "bottom")
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(16)
        }
        .onOpenURL { url in item = "Item \(url.lastPathComponent)" }
    }

    private func line(_ text: String, _ id: String) -> some View {
        Text(text).accessibilityIdentifier(id)
    }

    /// The test keeps the order number in a file on the host, whose path is the simulator's global
    /// default `DEJA_PARITY_ORDER_FILE`. `A|B` means `A` for this launch and `B` from the next one on.
    private static func nextOrder() -> String {
        guard let path = UserDefaults.standard.string(forKey: "DEJA_PARITY_ORDER_FILE"),
              let orders = try? String(contentsOfFile: path, encoding: .utf8) else { return "WC-1001" }
        let parts = orders.split(separator: "|", maxSplits: 1)
        if parts.count == 2 {
            try? String(parts[1]).write(toFile: path, atomically: false, encoding: .utf8)
        }
        return String(parts.first ?? "")
    }
}
