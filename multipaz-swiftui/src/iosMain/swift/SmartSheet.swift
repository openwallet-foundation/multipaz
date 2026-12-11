import SwiftUI

/// A bottom sheet that intelligently adjusts its height to its content and manages scroll state.
///
/// `SmartSheet` calculates the intrinsic height of its content and sets the sheet's detent
/// to match exactly. It also provides a "Terms of Service" style interaction pattern,
/// tracking whether the user has scrolled to the bottom of the content.
///
/// ## Features
/// - **Dynamic Sizing**: Shrinks to fit short content, expands for long content.
/// - **Scroll Tracking**: Detects when the bottom of the content is visible.
/// - **Smart Navigation**: Provides a "Page Down" capability via the footer closure.
///
/// ## Usage
/// ```swift
/// SmartSheet(maxHeight: 500) {
///     Text("Header")
/// } content: {
///     Text("Long legal text...")
/// } footer: { isAtBottom, scrollDown in
///     if isAtBottom {
///         Button("Accept") { }
///     } else {
///         Button("More") { scrollDown() }
///     }
/// }
/// ```
public struct SmartSheet<Header: View, Content: View, Footer: View>: View {
    
    /// The maximum height in points the sheet is allowed to grow to.
    ///
    /// If the content is taller than this value, the sheet stops growing and becomes scrollable.
    /// Pass `.infinity` to allow the sheet to grow to the maximum available screen height.
    public var maxHeight: CGFloat
    
    /// Whether to apply presentation detents based on the calculated height.
    public var updateDetents: Bool
    
    /// Optional binding to propagate the calculated height to a parent view.
    public var heightBinding: Binding<CGFloat>?
    
    /// Optional binding to propagate whether the sheet content exceeds the visible scroll container
    /// (i.e. the sheet has reached its maximum height and is scrollable).
    public var isScrollableBinding: Binding<Bool>?
    
    /// Optional trigger counter to programmatically scroll to the bottom without animation.
    public var scrollToBottomTrigger: Int = 0
    
    /// Whether this sheet is currently the top-most active view in a navigation stack.
    public var isActive: Bool = true
    
    /// Optional callback invoked when the scroll container/content heights change.
    public var onScrollMetricsChange: ((CGFloat, CGFloat) -> Void)? = nil
    
    /// Optional callback invoked when the content stops being, or starts being, scrolled to its end.
    ///
    /// A view can use this to require the user to read all of a long text before it enables an
    /// acceptance control. The value is `true` when the content fits without scrolling or when the
    /// last part of the content is visible.
    public var onAtBottomChange: ((Bool) -> Void)? = nil

    private let header: () -> Header
    private let content: () -> Content
    private let footer: (Bool, @escaping () -> Void) -> Footer
    
    // MARK: - Internal State
    
    /// The calculated height for the presentation detent.
    /// We store this in State (rather than a computed property) to prevent layout cycles
    /// when the height flickers during navigation transitions.
    @State private var presentationHeight: CGFloat = 100
    
    /// The height of the fixed header view.
    @State private var headerHeight: CGFloat = 0
    
    /// The height of the scrollable content view.
    @State private var contentHeight: CGFloat = 0
    
    /// The height of the fixed footer view.
    @State private var footerHeight: CGFloat = 0
    
    /// The height of the top safe area (e.g. Navigation Bar) imposed by the parent.
    @State private var topSafeAreaHeight: CGFloat = 0
    
    /// The vertical scroll offset.
    @State private var currentScrollY: CGFloat = 0
    
    /// The height of the visible scroll window.
    @State private var scrollContainerHeight: CGFloat = 0
    
    /// The total height of the scrollable content area.
    @State private var scrollContentHeight: CGFloat = 0
    
    /// Programmatic scroll control.
    @State private var scrollPosition = ScrollPosition()

    /// Last value reported through `onAtBottomChange`, to avoid redundant callbacks.
    @State private var reportedAtBottom: Bool? = nil

    /// Creates a smart sizing sheet.
    ///
    /// - Parameters:
    ///   - maxHeight: The limit for the sheet's height. Defaults to 500.
    ///                Pass `.infinity` to let the sheet fill the screen if needed.
    ///   - updateDetents: Whether to automatically apply detents to the sheet. Defaults to true.
    ///   - heightBinding: Optional binding to publish the computed detent height to a parent container.
    ///   - onScrollMetricsChange: Optional callback invoked with the scroll container height and the
    ///                            total content height whenever the scroll geometry changes.
    ///   - onAtBottomChange: Optional callback invoked when the content starts or stops being
    ///                       scrolled to its end.
    ///   - header: A fixed view pinned to the top of the sheet.
    ///   - content: The scrollable content.
    ///   - footer: A fixed view pinned to the bottom. The closure receives:
    ///     - `isAtBottom`: A boolean indicating if the end of the content is visible.
    ///     - `scrollDown`: A function to scroll the view down by one page (90% of visible height).
    public init(
        maxHeight: CGFloat = 500,
        updateDetents: Bool = true,
        heightBinding: Binding<CGFloat>? = nil,
        isScrollableBinding: Binding<Bool>? = nil,
        scrollToBottomTrigger: Int = 0,
        isActive: Bool = true,
        onScrollMetricsChange: ((CGFloat, CGFloat) -> Void)? = nil,
        onAtBottomChange: ((Bool) -> Void)? = nil,
        @ViewBuilder header: @escaping () -> Header,
        @ViewBuilder content: @escaping () -> Content,
        @ViewBuilder footer: @escaping (Bool, @escaping () -> Void) -> Footer
    ) {
        self.maxHeight = maxHeight
        self.updateDetents = updateDetents
        self.heightBinding = heightBinding
        self.isScrollableBinding = isScrollableBinding
        self.scrollToBottomTrigger = scrollToBottomTrigger
        self.isActive = isActive
        self.onScrollMetricsChange = onScrollMetricsChange
        self.onAtBottomChange = onAtBottomChange
        self.header = header
        self.content = content
        self.footer = footer
    }
    
    /// Determines if the user has viewed all the content.
    private var isAtBottom: Bool {
        // 1. Static Fit Optimization
        // If we have a finite maxHeight and the content is smaller than it,
        // we know immediately that everything is visible without checking scroll geometry.
        if maxHeight < .infinity && presentationHeight > 0 && presentationHeight <= maxHeight {
            return true
        }
        
        // 2. Runtime Scroll Check
        // If the scroll view hasn't loaded (height is 0), safely assume false.
        if scrollContainerHeight == 0 { return false }
        
        // 3. Geometry Check
        // Is the current scroll position + the window height >= the total content height?
        // We subtract 1.0 to handle potential floating point rounding errors.
        return (currentScrollY + scrollContainerHeight) >= (scrollContentHeight - 1.0)
    }
    
    /// Reports whether the content is scrolled to its end, based on pure scroll geometry.
    ///
    /// Unlike `isAtBottom`, this ignores the presentation height, so it is correct for sheets that
    /// manage their own detents (`updateDetents == false`).
    private func reportAtBottom(offsetY: CGFloat, containerHeight: CGFloat, contentHeight: CGFloat) {
        // Both heights must be measured: before layout reports them, a zero content height would
        // otherwise make every content look like it fits and report a false "at bottom".
        let atBottom = containerHeight > 0 && contentHeight > 0 &&
            (offsetY + containerHeight) >= (contentHeight - 1.0)
        if reportedAtBottom != atBottom {
            reportedAtBottom = atBottom
            onAtBottomChange?(atBottom)
        }
    }

    public var body: some View {
        let sheetContent = VStack(spacing: 0) {
            // 1. Measure Header
            header()
                .measureSize { headerHeight = $0.height }
            
            // 2. Measure Content
            ScrollView {
                content()
                    .measureSize { contentHeight = $0.height }
            }
            // Prevent collapse to 0, which triggers layout warning
            .frame(minHeight: 1)
            .scrollBounceBehavior(.basedOnSize)
            .scrollPosition($scrollPosition)
            // Monitor scroll geometry to update state
            .onScrollGeometryChange(for: SmartSheetScrollMetrics.self) { geo in
                SmartSheetScrollMetrics(
                    offsetY: geo.contentOffset.y,
                    containerHeight: geo.containerSize.height,
                    contentHeight: geo.contentSize.height
                )
            } action: { _, newValue in
                currentScrollY = newValue.offsetY
                scrollContainerHeight = newValue.containerHeight
                scrollContentHeight = newValue.contentHeight
                if isActive {
                    onScrollMetricsChange?(newValue.containerHeight, newValue.contentHeight)
                    reportAtBottom(
                        offsetY: newValue.offsetY,
                        containerHeight: newValue.containerHeight,
                        contentHeight: newValue.contentHeight
                    )
                }
                if let isScrollableBinding = isScrollableBinding {
                    let newTotal = headerHeight + contentHeight + footerHeight + topSafeAreaHeight
                    let constrained = maxHeight == .infinity ? newTotal : min(newTotal, maxHeight)
                    let isSettled = abs(constrained - presentationHeight) <= 1.0
                    let scrollable = isSettled && newValue.containerHeight > 0 && newValue.contentHeight > newValue.containerHeight + 1.0
                    if isScrollableBinding.wrappedValue != scrollable {
                        DispatchQueue.main.async {
                            isScrollableBinding.wrappedValue = scrollable
                        }
                    }
                }
            }
            .onChange(of: isActive) {
                if isActive && scrollContainerHeight > 0 {
                    onScrollMetricsChange?(scrollContainerHeight, scrollContentHeight)
                    reportAtBottom(
                        offsetY: currentScrollY,
                        containerHeight: scrollContainerHeight,
                        contentHeight: scrollContentHeight
                    )
                }
            }
            .onChange(of: scrollToBottomTrigger) {
                guard isActive else { return }
                let maxScroll = max(0, scrollContentHeight - scrollContainerHeight)
                currentScrollY = maxScroll
                scrollPosition = .init(point: CGPoint(x: 0, y: maxScroll))
                reportAtBottom(
                    offsetY: maxScroll,
                    containerHeight: scrollContainerHeight,
                    contentHeight: scrollContentHeight
                )
            }
            
            // 3. Measure Footer
            footer(isAtBottom) {
                // "Page Down" Logic
                let pageHeight = scrollContainerHeight
                // Target 90% of a page to keep some context
                let targetY = currentScrollY + (pageHeight * 0.9)
                let maxScroll = scrollContentHeight - scrollContainerHeight
                let finalY = min(targetY, maxScroll)
                
                withAnimation {
                    scrollPosition = .init(point: CGPoint(x: 0, y: finalY))
                }
            }
            .measureSize { footerHeight = $0.height }
        }
        // 4. Measure Safe Area (Navigation Bar)
        // We attach this to the background of the root VStack to see what the
        // parent container (NavigationStack) is imposing on us.
        .background(
            GeometryReader { proxy in
                Color.clear
                    .onAppear {
                        if updateDetents || heightBinding != nil {
                            topSafeAreaHeight = proxy.safeAreaInsets.top
                        }
                    }
                    .onChange(of: proxy.safeAreaInsets) { insets in
                        if updateDetents || heightBinding != nil {
                            topSafeAreaHeight = insets.top
                        }
                    }
            }
        )
        // 5. Calculate Final Height
        // We do this in .onChange rather than a computed var to filter out "0" flickers
        .onChange(of: headerHeight + contentHeight + footerHeight + topSafeAreaHeight) {
             guard updateDetents || heightBinding != nil else { return }
             let newTotal = headerHeight + contentHeight + footerHeight + topSafeAreaHeight
             
             // FILTER: Ignore 0 or invalid heights to prevent the "fallback loop"
             guard newTotal > 10 else { return }

             let constrained = maxHeight == .infinity ? newTotal : min(newTotal, maxHeight)
             
             // DEBOUNCE: Only update if the change is significant (> 0.5pt)
             // This prevents infinite loops where the height shifts by 0.00000001
             if abs(constrained - presentationHeight) > 0.5 {
                 // Dispatch to next runloop to ensure we aren't updating State during View render
                 DispatchQueue.main.async {
                     presentationHeight = constrained
                     heightBinding?.wrappedValue = constrained
                     if let isScrollableBinding = isScrollableBinding, scrollContainerHeight > 0 {
                         let scrollable = scrollContentHeight > scrollContainerHeight + 1.0
                         if isScrollableBinding.wrappedValue != scrollable {
                             isScrollableBinding.wrappedValue = scrollable
                         }
                     }
                 }
             }
        }

        if updateDetents {
            sheetContent
                .presentationDetents([.height(presentationHeight)])
                .presentationDragIndicator(.visible)
        } else {
            sheetContent
        }
    }
}

// MARK: - Internal Helpers

/// Internal struct to transfer scroll data efficiently.
private struct SmartSheetScrollMetrics: Equatable {
    var offsetY: CGFloat
    var containerHeight: CGFloat
    var contentHeight: CGFloat
}

/// Private extension to read view size.
private extension View {
    func measureSize(onChange: @escaping (CGSize) -> Void) -> some View {
        background(
            GeometryReader { proxy in
                Color.clear
                    .preference(key: SmartSheetSizeKey.self, value: proxy.size)
            }
        )
        .onPreferenceChange(SmartSheetSizeKey.self) { size in
            DispatchQueue.main.async {
                onChange(size)
            }
        }
    }
}

/// A PreferenceKey to bubble up the content size.
private struct SmartSheetSizeKey: PreferenceKey {
    static let defaultValue: CGSize = .zero
    static func reduce(value: inout CGSize, nextValue: () -> CGSize) {
        let next = nextValue()
        value = CGSize(
            width: max(value.width, next.width),
            height: max(value.height, next.height)
        )
    }
}
