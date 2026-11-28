using System.Windows.Media;
using System.Windows.Controls;
using System.Windows;
using System.Windows.Input;
using System.Windows.Media.Animation;
using WinShield.Ui;
using WinShield.ViewModels;

namespace WinShield;

public partial class MainWindow : Window
{
    public event EventHandler? SignOutRequested;

    private bool _full;
    private WindowStyle _prevStyle;
    private ResizeMode _prevResize;
    private WindowState _prevState;

    public MainWindow(ShellViewModel shell, string username)
    {
        InitializeComponent();
        DataContext = shell;
        UserText.Text = username;
        UpdateThemeButton();
        if (App.Animate)
        {
            Root.Opacity = 0;
            Loaded += (_, _) => Root.BeginAnimation(OpacityProperty, new DoubleAnimation(0, 1, TimeSpan.FromMilliseconds(500)));
        }
        MouseWheel += (_, e) =>
        {
            if (Keyboard.Modifiers != ModifierKeys.Control) return;
            SetZoom(Zoom.ScaleX + (e.Delta > 0 ? 0.1 : -0.1));
            e.Handled = true;
        };
    }

    /// <summary>Each tab slides up and fades in when selected.</summary>
    private void OnTabChanged(object sender, SelectionChangedEventArgs e)
    {
        if (!ReferenceEquals(e.Source, Tabs) || !App.Animate) return;
        if (Tabs.SelectedItem is TabItem { Content: FrameworkElement fe })
        {
            var move = new TranslateTransform(0, 26);
            fe.RenderTransform = move;
            var ease = new CubicEase { EasingMode = EasingMode.EaseOut };
            var dur = TimeSpan.FromMilliseconds(420);
            move.BeginAnimation(TranslateTransform.YProperty, new DoubleAnimation(26, 0, dur) { EasingFunction = ease });
            fe.BeginAnimation(OpacityProperty, new DoubleAnimation(0, 1, dur));
            Dispatcher.BeginInvoke(new Action(() => StaggerCards(fe)), System.Windows.Threading.DispatcherPriority.Loaded);
        }
    }

    /// <summary>Cards and tiles rise in one after another.</summary>
    private static void StaggerCards(DependencyObject root)
    {
        var cards = new List<Border>();
        void Walk(DependencyObject d)
        {
            for (int i = 0; i < VisualTreeHelper.GetChildrenCount(d); i++)
            {
                var c = VisualTreeHelper.GetChild(d, i);
                if (c is Border b && b.Effect is System.Windows.Media.Effects.DropShadowEffect) cards.Add(b);
                Walk(c);
            }
        }
        Walk(root);
        for (int i = 0; i < cards.Count && i < 14; i++)
        {
            var b = cards[i];
            var move = new TranslateTransform(0, 34);
            b.RenderTransform = move;
            b.Opacity = 0;
            var begin = TimeSpan.FromMilliseconds(70 * i);
            var dur = TimeSpan.FromMilliseconds(520);
            var ease = new CubicEase { EasingMode = EasingMode.EaseOut };
            var fade = new DoubleAnimation(0, 1, dur) { BeginTime = begin, FillBehavior = FillBehavior.HoldEnd };
            var rise = new DoubleAnimation(34, 0, dur) { BeginTime = begin, EasingFunction = ease, FillBehavior = FillBehavior.HoldEnd };
            fade.Completed += (_, _) => { b.BeginAnimation(OpacityProperty, null); b.Opacity = 1; };
            rise.Completed += (_, _) => { move.BeginAnimation(TranslateTransform.YProperty, null); move.Y = 0; };
            b.BeginAnimation(OpacityProperty, fade);
            move.BeginAnimation(TranslateTransform.YProperty, rise);
        }
    }

    private void OnSignOut(object sender, RoutedEventArgs e) => SignOutRequested?.Invoke(this, EventArgs.Empty);

    // ---------------------------------------------------------------- light / dark

    private void OnToggleTheme(object sender, RoutedEventArgs e)
    {
        ThemeManager.Toggle();
        UpdateThemeButton();
    }

    // The button names the mode you will get when you click it.
    private void UpdateThemeButton() => ThemeBtn.Content = ThemeManager.IsDark ? "\u2600  Light mode" : "\u263E  Dark mode";

    // ---------------------------------------------------------------- window size

    private void OnMinimize(object sender, RoutedEventArgs e) => WindowState = WindowState.Minimized;

    private void OnMaximize(object sender, RoutedEventArgs e)
    {
        if (_full) ExitFullScreen();
        WindowState = WindowState == WindowState.Maximized ? WindowState.Normal : WindowState.Maximized;
    }

    private void OnStateChanged(object? sender, EventArgs e) =>
        MaxBtn.Content = WindowState == WindowState.Maximized ? "\u2750" : "\u25A1";

    private void OnFullScreen(object sender, RoutedEventArgs e) { if (_full) ExitFullScreen(); else EnterFullScreen(); }

    private void EnterFullScreen()
    {
        _prevStyle = WindowStyle; _prevResize = ResizeMode; _prevState = WindowState;
        WindowStyle = WindowStyle.None;
        ResizeMode = ResizeMode.NoResize;
        WindowState = WindowState.Normal;      // re-apply Maximized so the taskbar is covered
        WindowState = WindowState.Maximized;
        _full = true;
        FullBtn.Content = "\u2715";
    }

    private void ExitFullScreen()
    {
        WindowStyle = _prevStyle;
        ResizeMode = _prevResize;
        WindowState = _prevState == WindowState.Minimized ? WindowState.Normal : _prevState;
        _full = false;
        FullBtn.Content = "\u26F6";
    }

    // ---------------------------------------------------------------- zoom

    private void OnZoomIn(object sender, RoutedEventArgs e) => SetZoom(Zoom.ScaleX + 0.1);
    private void OnZoomOut(object sender, RoutedEventArgs e) => SetZoom(Zoom.ScaleX - 0.1);

    private void SetZoom(double v)
    {
        v = Math.Round(Math.Clamp(v, 0.7, 1.8), 1);
        Zoom.ScaleX = v; Zoom.ScaleY = v;
    }

    private void OnKey(object sender, KeyEventArgs e)
    {
        var ctrl = Keyboard.Modifiers == ModifierKeys.Control;
        if (e.Key == Key.F11) { OnFullScreen(this, e); e.Handled = true; }
        else if (e.Key == Key.Escape && _full) { ExitFullScreen(); e.Handled = true; }
        else if (ctrl && (e.Key is Key.OemPlus or Key.Add)) { SetZoom(Zoom.ScaleX + 0.1); e.Handled = true; }
        else if (ctrl && (e.Key is Key.OemMinus or Key.Subtract)) { SetZoom(Zoom.ScaleX - 0.1); e.Handled = true; }
        else if (ctrl && (e.Key is Key.D0 or Key.NumPad0)) { SetZoom(1.0); e.Handled = true; }
    }
}
