using Avalonia.Controls;
using Avalonia.Interactivity;
using Avalonia.Media;
using Avalonia.Media.Immutable;

namespace ScanBMC.App.Dialogs;

public enum DialogKind
{
    Info,
    Warning,
    Error,
}

public partial class MessageDialog : Window
{
    private static readonly IBrush InfoBrush = new ImmutableSolidColorBrush(Color.FromRgb(0x00, 0x67, 0xC0));
    private static readonly IBrush WarningBrush = new ImmutableSolidColorBrush(Color.FromRgb(0xC5, 0x7B, 0x00));
    private static readonly IBrush ErrorBrush = new ImmutableSolidColorBrush(Color.FromRgb(0xC4, 0x2B, 0x1C));

    public MessageDialog()
    {
        InitializeComponent();
    }

    public static async Task ShowAsync(Window owner, string title, string message, DialogKind kind = DialogKind.Info)
    {
        var dlg = new MessageDialog
        {
            Title = title,
        };
        dlg.MessageText.Text = message;
        (dlg.IconBadge.Background, dlg.IconGlyph.Text) = kind switch
        {
            DialogKind.Warning => (WarningBrush, "!"),
            DialogKind.Error => (ErrorBrush, "×"),
            _ => (InfoBrush, "i"),
        };

        await dlg.ShowDialog(owner);
    }

    private void OkButton_Click(object? sender, RoutedEventArgs e)
    {
        Close();
    }
}
