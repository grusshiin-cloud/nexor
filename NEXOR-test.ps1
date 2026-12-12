# NEXOR - system audit tool
param()
$Global:NexorVersion = '1.1.0'
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase, System.Xaml, Microsoft.VisualBasic

# Row type with change notification so the checkboxes bind reliably.
Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
namespace Nexor {
  public class Row : INotifyPropertyChanged {
    public event PropertyChangedEventHandler PropertyChanged;
    private bool _checked;
    public bool IsChecked {
      get { return _checked; }
      set { if (_checked != value) { _checked = value; var h = PropertyChanged; if (h != null) { h(this, new PropertyChangedEventArgs("IsChecked")); } } }
    }
    public string SevKey { get; set; }
    public string SevLabel { get; set; }
    public string Title { get; set; }
    public string Category { get; set; }
    public string Detail { get; set; }
    public string How { get; set; }
    public string Path { get; set; }
    public long SizeBytes { get; set; }
    public string SizeText { get; set; }
    public string Sub { get; set; }
    public bool CanDelete { get; set; }
    public bool Selectable { get; set; }
    public bool AutoCheck { get; set; }
    public object Meta { get; set; }
    public object Icon { get; set; }
  }
}
'@

# Тихая отправка в Корзину через оболочку Windows: без подтверждений, без
# диалогов «файл занят» и без лишних кликов. Microsoft.VisualBasic умеет
# только «показывать ошибки», а UIOption.NoUI не существует вовсе.
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
namespace Nexor {
  public static class ShellFs {
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct SHFILEOPSTRUCT {
      public IntPtr hwnd;
      public uint wFunc;
      [MarshalAs(UnmanagedType.LPWStr)] public string pFrom;
      [MarshalAs(UnmanagedType.LPWStr)] public string pTo;
      public ushort fFlags;
      public bool fAnyOperationsAborted;
      public IntPtr hNameMappings;
      [MarshalAs(UnmanagedType.LPWStr)] public string lpszProgressTitle;
    }
    [DllImport("shell32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern int SHFileOperation(ref SHFILEOPSTRUCT lpFileOp);
    // FO_DELETE + FOF_SILENT|FOF_NOCONFIRMATION|FOF_ALLOWUNDO|FOF_NOERRORUI|FOF_NOCONFIRMMKDIR
    public static int Delete(string path) {
      try {
        SHFILEOPSTRUCT op = new SHFILEOPSTRUCT();
        op.wFunc = 0x0003;
        op.pFrom = path + "\0";
        op.fFlags = 0x0004 | 0x0010 | 0x0040 | 0x0400 | 0x0200;
        return SHFileOperation(ref op);
      } catch { return -1; }
    }
  }
}
'@

$appDir = if ($PSScriptRoot) { $PSScriptRoot }
          elseif ($MyInvocation.MyCommand.Path) { Split-Path -Parent $MyInvocation.MyCommand.Path }
          else { 'D:\NEXOR' }
$libPath = Join-Path $appDir 'lib\Scanner.ps1'
. $libPath

# Если установщик включил «запускать от администратора» — перезапускаемся с правами.
# Конфиг разбирает Scanner.ps1 (Get-NexorConfig) — один разбор на всю программу.
$nexorCfg = Join-Path $appDir 'nexor.cfg'
$cfg = Get-NexorConfig -BaseDir $appDir
$wantAdmin = [bool]$cfg.Admin
$configWidget = [bool]$cfg.Widget
$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$isElevatedArg = ($args -contains '--elevated')
$isWidgetArg = ($args -contains '--widget')
$Global:NexorExclude = @($cfg.Exclude | Where-Object { $_ })
$Global:AutoScan = ($args -contains '--auto')
$Global:AutoExit = ($args -contains '--exit')
$Global:IsWidget = $isWidgetArg
$Global:ShowTray = ($isWidgetArg -or $configWidget)
# Если нас запустил NEXOR.exe (лаунчер), он уже показывал UAC. Когда пользователь
# нажал «Нет», лаунчер продолжает работу — второй запрос здесь только мешает.
$insideHost = $false
try { $insideHost = ((Get-Process -Id $PID -ErrorAction Stop).ProcessName -ieq 'NEXOR') } catch {}
if ($wantAdmin -and -not $admin -and -not $isElevatedArg -and -not $isWidgetArg -and -not $insideHost) {
    try {
        # Флаг --elevated передаётся через аргументы командной строки (надёжнее переменной окружения при runas).
        # Перезапускаемся через NEXOR.exe, если он есть рядом (не открываем консоль PowerShell).
        $selfExe = Join-Path $appDir 'NEXOR.exe'
        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $elevatedArgs = @($args) + @('--elevated')
        if (Test-Path -LiteralPath $selfExe) {
            $psi.FileName = $selfExe
            $psi.Arguments = ($elevatedArgs -join ' ')
            $psi.WorkingDirectory = $appDir
        } else {
            $psi.FileName = 'powershell.exe'
            $psi.Arguments = '-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "' + (Join-Path $appDir 'NEXOR.ps1') + '" ' + ($elevatedArgs -join ' ')
        }
        $psi.Verb = 'runas'
        $psi.UseShellExecute = $true
        [System.Diagnostics.Process]::Start($psi) | Out-Null
        exit
    } catch {}
}

[xml]$xaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="NEXOR" Width="1280" Height="820" MinWidth="1080" MinHeight="660"
        WindowStartupLocation="CenterScreen" Background="#090A0C"
        UseLayoutRounding="True" FontFamily="Segoe UI">
  <Window.Resources>
    <SolidColorBrush x:Key="Fg" Color="#E8EAED"/>
    <SolidColorBrush x:Key="Muted" Color="#8A8F98"/>

    <Style x:Key="Btn" TargetType="Button">
      <Setter Property="Foreground" Value="#E8EAED"/>
      <Setter Property="Background" Value="#1A1D22"/>
      <Setter Property="BorderThickness" Value="0"/>
      <Setter Property="Padding" Value="14,8"/>
      <Setter Property="FontSize" Value="12.5"/>
      <Setter Property="Cursor" Value="Hand"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="Button">
            <Border x:Name="b" Background="{TemplateBinding Background}" CornerRadius="8" Padding="{TemplateBinding Padding}">
              <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center"/>
            </Border>
            <ControlTemplate.Triggers>
              <Trigger Property="IsMouseOver" Value="True">
                <Setter TargetName="b" Property="Background" Value="#242830"/>
              </Trigger>
              <Trigger Property="IsPressed" Value="True">
                <Setter TargetName="b" Property="Background" Value="#2F343C"/>
              </Trigger>
              <Trigger Property="IsEnabled" Value="False">
                <Setter TargetName="b" Property="Background" Value="#111316"/>
                <Setter Property="Foreground" Value="#3E434B"/>
              </Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>

    <Style x:Key="BtnPrimary" TargetType="Button" BasedOn="{StaticResource Btn}">
      <Setter Property="Background" Value="#9BA3AE"/>
      <Setter Property="FontWeight" Value="SemiBold"/>
      <Setter Property="Foreground" Value="#14161A"/>
      <Setter Property="Padding" Value="20,10"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="Button">
            <Border x:Name="b" Background="{TemplateBinding Background}" CornerRadius="8" Padding="{TemplateBinding Padding}">
              <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center"/>
            </Border>
            <ControlTemplate.Triggers>
              <Trigger Property="IsMouseOver" Value="True">
                <Setter TargetName="b" Property="Background" Value="#B4BBC5"/>
              </Trigger>
              <Trigger Property="IsPressed" Value="True">
                <Setter TargetName="b" Property="Background" Value="#848C97"/>
              </Trigger>
              <Trigger Property="IsEnabled" Value="False">
                <Setter TargetName="b" Property="Background" Value="#23262C"/>
                <Setter Property="Foreground" Value="#565B63"/>
              </Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>

    <Style x:Key="BtnDanger" TargetType="Button" BasedOn="{StaticResource Btn}">
      <Setter Property="Background" Value="#B4232F"/>
      <Setter Property="Foreground" Value="#FFFFFF"/>
      <Setter Property="FontWeight" Value="SemiBold"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="Button">
            <Border x:Name="b" Background="{TemplateBinding Background}" CornerRadius="8" Padding="{TemplateBinding Padding}">
              <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center"/>
            </Border>
            <ControlTemplate.Triggers>
              <Trigger Property="IsMouseOver" Value="True">
                <Setter TargetName="b" Property="Background" Value="#CC2A33"/>
              </Trigger>
              <Trigger Property="IsPressed" Value="True">
                <Setter TargetName="b" Property="Background" Value="#951B25"/>
              </Trigger>
              <Trigger Property="IsEnabled" Value="False">
                <Setter TargetName="b" Property="Background" Value="#3A2226"/>
                <Setter Property="Foreground" Value="#7A5560"/>
              </Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>

    <Style x:Key="Chip" TargetType="Button">
      <Setter Property="Foreground" Value="#8A8F98"/>
      <Setter Property="Background" Value="#14161A"/>
      <Setter Property="Padding" Value="11,5"/>
      <Setter Property="FontSize" Value="11.5"/>
      <Setter Property="Cursor" Value="Hand"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="Button">
            <Border x:Name="b" Background="{TemplateBinding Background}" CornerRadius="11" BorderThickness="1" BorderBrush="#1F2228" Padding="{TemplateBinding Padding}">
              <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center"/>
            </Border>
            <ControlTemplate.Triggers>
              <Trigger Property="IsMouseOver" Value="True">
                <Setter TargetName="b" Property="Background" Value="#1A1D22"/>
                <Setter Property="Foreground" Value="#E8EAED"/>
              </Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>

    <Style x:Key="ListItem" TargetType="ListBoxItem">
      <Setter Property="Padding" Value="0"/>
      <Setter Property="Margin" Value="0,0,0,6"/>
      <Setter Property="HorizontalContentAlignment" Value="Stretch"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="ListBoxItem">
            <Border x:Name="bd" Background="#EB14161A" CornerRadius="10" BorderThickness="1" BorderBrush="#1F2228" Padding="10,9">
              <ContentPresenter/>
            </Border>
            <ControlTemplate.Triggers>
              <Trigger Property="IsMouseOver" Value="True">
                <Setter TargetName="bd" Property="BorderBrush" Value="#2B2F37"/>
                <Setter TargetName="bd" Property="Background" Value="#171A1F"/>
              </Trigger>
              <Trigger Property="IsSelected" Value="True">
                <Setter TargetName="bd" Property="BorderBrush" Value="#9BA3AE"/>
                <Setter TargetName="bd" Property="Background" Value="#191C21"/>
              </Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>

    <Style x:Key="Scroll" TargetType="ScrollBar">
      <Setter Property="Width" Value="8"/>
      <Setter Property="Background" Value="Transparent"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="ScrollBar">
            <Grid Background="Transparent" Width="8">
              <Track x:Name="PART_Track" IsDirectionReversed="True">
                <Track.Thumb>
                  <Thumb>
                    <Thumb.Template>
                      <ControlTemplate TargetType="Thumb">
                        <Border Background="#2F343C" CornerRadius="4" Margin="1,0"/>
                      </ControlTemplate>
                    </Thumb.Template>
                  </Thumb>
                </Track.Thumb>
              </Track>
            </Grid>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>

    <Style x:Key="SearchBox" TargetType="TextBox">
      <Setter Property="Background" Value="#14161A"/>
      <Setter Property="Foreground" Value="#E8EAED"/>
      <Setter Property="BorderBrush" Value="#1F2228"/>
      <Setter Property="BorderThickness" Value="1"/>
      <Setter Property="Padding" Value="8,5"/>
      <Setter Property="FontSize" Value="11.5"/>
      <Setter Property="CaretBrush" Value="#E8EAED"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="TextBox">
            <Border x:Name="bd" Background="{TemplateBinding Background}" BorderBrush="{TemplateBinding BorderBrush}"
                    BorderThickness="{TemplateBinding BorderThickness}" CornerRadius="8" Padding="{TemplateBinding Padding}">
              <ScrollViewer x:Name="PART_ContentHost" VerticalAlignment="Center"/>
            </Border>
            <ControlTemplate.Triggers>
              <Trigger Property="IsKeyboardFocused" Value="True">
                <Setter TargetName="bd" Property="BorderBrush" Value="#3A4150"/>
              </Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>

    <Style x:Key="Check" TargetType="CheckBox">
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="CheckBox">
            <Border x:Name="box" Width="18" Height="18" CornerRadius="5" Background="#1A1D22" BorderThickness="1.5" BorderBrush="#3A4150">
              <TextBlock x:Name="mark" Text="&#x2713;" FontSize="12" FontWeight="Bold" Foreground="#0B0D10"
                         HorizontalAlignment="Center" VerticalAlignment="Center" Visibility="Collapsed"/>
            </Border>
            <ControlTemplate.Triggers>
              <Trigger Property="IsChecked" Value="True">
                <Setter TargetName="box" Property="Background" Value="#3DD68C"/>
                <Setter TargetName="box" Property="BorderBrush" Value="#3DD68C"/>
                <Setter TargetName="mark" Property="Visibility" Value="Visible"/>
              </Trigger>
              <Trigger Property="IsMouseOver" Value="True">
                <Setter TargetName="box" Property="BorderBrush" Value="#5A6274"/>
              </Trigger>
              <Trigger Property="IsEnabled" Value="False">
                <Setter TargetName="box" Property="Background" Value="#111316"/>
                <Setter TargetName="box" Property="BorderBrush" Value="#252A34"/>
                <Setter TargetName="mark" Property="Foreground" Value="#2A303B"/>
              </Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>
  </Window.Resources>

  <Grid>
    <Grid.Background>
      <LinearGradientBrush StartPoint="0,0" EndPoint="1,1">
        <GradientStop Color="#090A0C" Offset="0"/>
        <GradientStop Color="#0B0D10" Offset="1"/>
      </LinearGradientBrush>
    </Grid.Background>

    <Grid.RowDefinitions>
      <RowDefinition Height="76"/>
      <RowDefinition Height="Auto"/>
      <RowDefinition Height="Auto"/>
      <RowDefinition Height="*"/>
      <RowDefinition Height="34"/>
    </Grid.RowDefinitions>

    <!-- ===== silver atom watermark: painted BEHIND all panels, so orbits never cross text ===== -->
    <Grid Grid.Row="0" Grid.RowSpan="5" IsHitTestVisible="False" Opacity="0.30" ClipToBounds="True">
      <Grid Width="1320" Height="1320" HorizontalAlignment="Center" VerticalAlignment="Center"
            RenderTransformOrigin="0.5,0.5">
        <Grid.RenderTransform><RotateTransform Angle="14"/></Grid.RenderTransform>
        <Ellipse Stroke="#D2D9E2" StrokeThickness="2" Width="1270" Height="480"
                 HorizontalAlignment="Center" VerticalAlignment="Center" RenderTransformOrigin="0.5,0.5"/>
        <Ellipse Stroke="#D2D9E2" StrokeThickness="2" Width="1270" Height="480"
                 HorizontalAlignment="Center" VerticalAlignment="Center" RenderTransformOrigin="0.5,0.5">
          <Ellipse.RenderTransform><RotateTransform Angle="60"/></Ellipse.RenderTransform>
        </Ellipse>
        <Ellipse Stroke="#D2D9E2" StrokeThickness="2" Width="1270" Height="480"
                 HorizontalAlignment="Center" VerticalAlignment="Center" RenderTransformOrigin="0.5,0.5">
          <Ellipse.RenderTransform><RotateTransform Angle="120"/></Ellipse.RenderTransform>
        </Ellipse>
      </Grid>
    </Grid>

    <!-- ===== Header ===== -->
    <Grid Grid.Row="0" Background="#EB090A0C">
      <Grid Margin="22,0,22,0">
        <Grid.ColumnDefinitions>
          <ColumnDefinition Width="*"/>
          <ColumnDefinition Width="Auto"/>
        </Grid.ColumnDefinitions>
        <StackPanel Grid.Column="0" Orientation="Horizontal" VerticalAlignment="Center">
        <Image x:Name="LogoImg" Width="42" Height="42" Stretch="Uniform" VerticalAlignment="Center"/>
        <StackPanel Margin="13,0,0,0" VerticalAlignment="Center">
          <TextBlock Text="NEXOR" FontSize="20" FontWeight="Bold" Foreground="#E8EAED"/>
          <TextBlock Text="аудит системы · чистка дисков · службы" FontSize="10.5" Foreground="#8A8F98" Margin="0,1,0,0"/>
        </StackPanel>
      </StackPanel>

      <StackPanel Grid.Column="1" Orientation="Horizontal" HorizontalAlignment="Right" VerticalAlignment="Center">
        <Button x:Name="BtnJunk" Style="{StaticResource Btn}" Content="Мусор" Margin="0,0,0,0"/>
        <Button x:Name="BtnGames" Style="{StaticResource Btn}" Content="Игры" Margin="7,0,0,0"/>
        <Button x:Name="BtnServices" Style="{StaticResource Btn}" Content="Службы" Margin="7,0,0,0"/>
        <Button x:Name="BtnApps" Style="{StaticResource Btn}" Content="Программы" Margin="7,0,0,0"/>
        <Button x:Name="BtnMisc" Style="{StaticResource Btn}" Content="Разное" Margin="7,0,0,0"/>
        <Button x:Name="BtnReport" Style="{StaticResource Btn}" Content="Отчёт" Margin="7,0,0,0"/>
        <Button x:Name="BtnMap" Style="{StaticResource Btn}" Content="Карта диска" Margin="7,0,0,0" ToolTip="Показать, что занимает место на диске"/>
        <Button x:Name="BtnMonitor" Style="{StaticResource Btn}" Content="Мониторинг" Margin="7,0,0,0"/>
        <Button x:Name="BtnSettings" Style="{StaticResource Btn}" Content="Настройки" Margin="7,0,0,0"/>
      </StackPanel>
      </Grid>
    </Grid>

    <!-- ===== Section bar: which section is open + explicit start button ===== -->
    <Border Grid.Row="1" Background="#14E8EAED" BorderBrush="#1AFFFFFF" BorderThickness="0,0,0,1"
            Padding="22,7,22,7">
      <Grid>
        <Grid.ColumnDefinitions>
          <ColumnDefinition Width="*"/>
          <ColumnDefinition Width="Auto"/>
        </Grid.ColumnDefinitions>
        <StackPanel Grid.Column="0" Orientation="Horizontal" VerticalAlignment="Center">
          <TextBlock Text="Раздел:" FontSize="11.5" Foreground="#707682" VerticalAlignment="Center"/>
          <TextBlock x:Name="TxtSection" Text="Все разделы" FontSize="12.5" FontWeight="SemiBold"
                     Foreground="#E8EAED" Margin="7,0,0,0" VerticalAlignment="Center"/>
          <TextBlock x:Name="TxtSectionHint" Text="— нажмите «Начать проверку», чтобы запустить поиск"
                     FontSize="10.5" Foreground="#707682" Margin="11,0,0,0" VerticalAlignment="Center"/>
        </StackPanel>
        <StackPanel Grid.Column="1" Orientation="Horizontal" VerticalAlignment="Center">
          <Button x:Name="BtnRunSection" Style="{StaticResource BtnPrimary}" Content="ПРОВЕРИТЬ РАЗДЕЛ"
                  MinWidth="168"/>
          <Button x:Name="BtnScanAll" Style="{StaticResource Btn}" Content="Проверить всё" Margin="7,0,0,0"
                  ToolTip="Полная проверка всех разделов. Может занять пару минут."/>
        </StackPanel>
      </Grid>
    </Border>

    <!-- ===== Progress + actions ===== -->
    <Grid Grid.Row="2" Margin="22,10,22,12">
      <Grid.ColumnDefinitions>
        <ColumnDefinition Width="*"/>
        <ColumnDefinition Width="Auto"/>
      </Grid.ColumnDefinitions>

      <StackPanel Grid.Column="0" VerticalAlignment="Center" Margin="0,0,20,0">
        <TextBlock x:Name="TxtPhase" Text="Готов к сканированию" FontSize="11.5" Foreground="#8A8F98"/>
        <Border Height="4" CornerRadius="2" Background="#1A1D22" Margin="0,7,0,0">
          <Border x:Name="ProgressRail" CornerRadius="2" ClipToBounds="True">
            <Border x:Name="ProgressFill" HorizontalAlignment="Left" Width="0" CornerRadius="2">
              <Border.Background>
                <LinearGradientBrush StartPoint="0,0" EndPoint="1,0">
                  <GradientStop Color="#9BA3AE" Offset="0"/>
                  <GradientStop Color="#D8DCE3" Offset="1"/>
                </LinearGradientBrush>
              </Border.Background>
            </Border>
          </Border>
        </Border>
      </StackPanel>

      <StackPanel Grid.Column="1" Orientation="Horizontal" VerticalAlignment="Center">
        <CheckBox x:Name="ChkAll" Style="{StaticResource Check}" VerticalAlignment="Center" Margin="0,0,7,0"
                  ToolTip="Отметить все безопасные находки"/>
        <TextBlock Text="Выбрать всё безопасное" FontSize="11.5" Foreground="#8A8F98" VerticalAlignment="Center" Margin="0,0,16,0"/>
        <Button x:Name="BtnService" Style="{StaticResource Btn}" Content="Отключить службу" IsEnabled="False" MinWidth="150" Margin="0,0,8,0" Visibility="Collapsed"
                ToolTip="Останавливает службу и переводит её в ручной запуск. Обратимо: кнопка «Включить службу» вернёт всё как было."/>
        <Button x:Name="BtnServiceOn" Style="{StaticResource Btn}" Content="Включить службу" IsEnabled="False" MinWidth="140" Margin="0,0,8,0" Visibility="Collapsed"
                ToolTip="Возвращает службе её прежний тип запуска и запускает её."/>
        <Button x:Name="BtnUninstall" Style="{StaticResource Btn}" Content="Удалить программу" IsEnabled="False" MinWidth="150" Margin="0,0,8,0" Visibility="Collapsed"/>
        <Button x:Name="BtnRecycle" Style="{StaticResource Btn}" Content="Корзина" MinWidth="96" Margin="0,0,8,0"
                ToolTip="Открыть Корзину: оттуда можно вернуть удалённые файлы."/>
        <Button x:Name="BtnOpen" Style="{StaticResource Btn}" Content="Открыть папку" IsEnabled="False" MinWidth="118"/>
        <Button x:Name="BtnDelete" Style="{StaticResource BtnDanger}" Content="Удалить" IsEnabled="False" MinWidth="96" Margin="8,0,0,0"/>
      </StackPanel>
    </Grid>

    <!-- ===== Body ===== -->
    <Grid Grid.Row="3" Margin="22,0,22,0">
      <Grid.ColumnDefinitions>
        <ColumnDefinition Width="214"/>
        <ColumnDefinition Width="*"/>
        <ColumnDefinition Width="350"/>
      </Grid.ColumnDefinitions>

      <!-- Left: stats -->
      <ScrollViewer Grid.Column="0" VerticalScrollBarVisibility="Auto" HorizontalScrollBarVisibility="Disabled" Margin="0,0,14,0">
        <StackPanel>
          <TextBlock Text="СВОДКА" FontSize="9.5" FontWeight="SemiBold" Foreground="#707682" Margin="2,0,0,7"/>

          <Border Background="#EB14161A" CornerRadius="11" Padding="13" Margin="0,0,0,7">
            <StackPanel>
              <TextBlock Text="Безопасно удалить" FontSize="10.5" Foreground="#3DD68C"/>
              <TextBlock x:Name="StatSafe" Text="&#8212;" FontSize="21" FontWeight="Bold" Foreground="#E8EAED" Margin="0,1,0,0"/>
              <TextBlock x:Name="StatSafeSize" Text="" FontSize="10.5" Foreground="#8A8F98" TextWrapping="Wrap"/>
            </StackPanel>
          </Border>

          <Border Background="#EB14161A" CornerRadius="11" Padding="13" Margin="0,0,0,7">
            <StackPanel>
              <TextBlock Text="Проверить вручную" FontSize="10.5" Foreground="#FFB020"/>
              <TextBlock x:Name="StatCaution" Text="&#8212;" FontSize="21" FontWeight="Bold" Foreground="#E8EAED" Margin="0,1,0,0"/>
              <TextBlock x:Name="StatCautionSize" Text="" FontSize="10.5" Foreground="#8A8F98" TextWrapping="Wrap"/>
            </StackPanel>
          </Border>

          <Border Background="#EB14161A" CornerRadius="11" Padding="13" Margin="0,0,0,7">
            <StackPanel>
              <TextBlock Text="Не удалять" FontSize="10.5" Foreground="#FF5C5C"/>
              <TextBlock x:Name="StatNever" Text="&#8212;" FontSize="21" FontWeight="Bold" Foreground="#E8EAED" Margin="0,1,0,0"/>
              <TextBlock Text="служебное, система" FontSize="10.5" Foreground="#8A8F98"/>
            </StackPanel>
          </Border>

          <TextBlock x:Name="TxtLifetime" Text="" FontSize="10.5" Foreground="#8A8F98" TextWrapping="Wrap" Margin="2,0,2,10"/>

          <Border Background="#EB14161A" CornerRadius="11" Padding="13" Margin="0,0,0,12">
            <StackPanel>
              <TextBlock Text="Отмечено к удалению" FontSize="10.5" Foreground="#D8DCE3"/>
              <TextBlock x:Name="StatSelected" Text="0" FontSize="21" FontWeight="Bold" Foreground="#E8EAED" Margin="0,1,0,0"/>
              <TextBlock x:Name="StatSelectedSize" Text="ничего не выбрано" FontSize="10.5" Foreground="#8A8F98" TextWrapping="Wrap"/>
            </StackPanel>
          </Border>

          <TextBlock Text="ФИЛЬТР" FontSize="9.5" FontWeight="SemiBold" Foreground="#707682" Margin="2,0,0,7"/>
          <WrapPanel>
            <Button x:Name="FAll" Style="{StaticResource Chip}" Content="Все" Background="#20242B" Foreground="#E8EAED" Margin="0,0,5,5"/>
            <Button x:Name="FSafe" Style="{StaticResource Chip}" Content="Безопасное" Margin="0,0,5,5"/>
            <Button x:Name="FCaution" Style="{StaticResource Chip}" Content="Проверить" Margin="0,0,5,5"/>
            <Button x:Name="FNever" Style="{StaticResource Chip}" Content="Не трогать" Margin="0,0,5,5"/>
          </WrapPanel>
          <StackPanel Orientation="Horizontal" Margin="2,12,0,0">
            <CheckBox x:Name="ChkShowInfo" Style="{StaticResource Check}" VerticalAlignment="Center" IsChecked="False"
                      ToolTip="Показать строки-справки: установленные программы, диски, сведения о системе."/>
            <TextBlock Text="Показывать справку" FontSize="10.5" Foreground="#8A8F98" VerticalAlignment="Center" Margin="8,0,0,0"/>
          </StackPanel>
          <TextBlock Text="ТИП ПУНКТОВ" FontSize="9.5" FontWeight="SemiBold" Foreground="#707682" Margin="2,8,0,7"/>
          <WrapPanel x:Name="CategoryFilter"/>
          <TextBlock x:Name="CatHint" Text="фильтр по типу появится после сканирования" FontSize="9.5" Foreground="#565B63" Margin="2,0,0,0" TextWrapping="Wrap"/>
        </StackPanel>
      </ScrollViewer>

      <!-- Center: list -->
      <Grid Grid.Column="1">
        <Grid.RowDefinitions>
          <RowDefinition Height="Auto"/>
          <RowDefinition Height="*"/>
        </Grid.RowDefinitions>
        <Grid Grid.Row="0" Margin="2,0,0,7">
          <Grid.ColumnDefinitions>
            <ColumnDefinition Width="*"/>
            <ColumnDefinition Width="Auto"/>
            <ColumnDefinition Width="Auto"/>
            <ColumnDefinition Width="Auto"/>
          </Grid.ColumnDefinitions>
          <TextBlock Grid.Column="0" x:Name="ListHeader" Text="НАХОДКИ" FontSize="9.5" FontWeight="SemiBold"
                     Foreground="#707682" VerticalAlignment="Center"/>
          <TextBlock Grid.Column="1" Text="Поиск:" FontSize="10.5" Foreground="#565B63" VerticalAlignment="Center" Margin="0,0,6,0"/>
          <TextBox Grid.Column="2" x:Name="TxtSearch" Width="190" Style="{StaticResource SearchBox}" VerticalAlignment="Center"
                   ToolTip="Искать по названию, пути и типу находки. Esc — очистить."/>
          <Button Grid.Column="3" x:Name="BtnSort" Style="{StaticResource Chip}" Content="размер ↓" Margin="7,0,0,0"
                  VerticalAlignment="Center" ToolTip="Переключить сортировку списка"/>
        </Grid>
        <Border Grid.Row="1" Background="#EB101317" CornerRadius="13" Padding="9">
          <ListBox x:Name="ListFindings" Background="Transparent" BorderThickness="0"
                   ScrollViewer.HorizontalScrollBarVisibility="Disabled"
                   ItemContainerStyle="{StaticResource ListItem}"
                   SelectionMode="Single">
            <ListBox.Resources>
              <Style TargetType="ScrollBar" BasedOn="{StaticResource Scroll}"/>
            </ListBox.Resources>
            <ListBox.ItemTemplate>
              <DataTemplate>
                <Grid>
                  <Grid.ColumnDefinitions>
                    <ColumnDefinition Width="Auto"/>
                    <ColumnDefinition Width="Auto"/>
                    <ColumnDefinition Width="Auto"/>
                    <ColumnDefinition Width="*"/>
                    <ColumnDefinition Width="Auto"/>
                  </Grid.ColumnDefinitions>

                  <CheckBox Grid.Column="0" Style="{StaticResource Check}" VerticalAlignment="Center" Margin="0,0,10,0"
                            IsChecked="{Binding IsChecked, Mode=TwoWay}" IsEnabled="{Binding Selectable}"/>

                  <!-- Значок игры (для раздела «Игры»), у остальных строк пусто -->
                  <Image Grid.Column="1" Source="{Binding Icon}" Width="22" Height="22" Margin="0,0,9,0"
                         VerticalAlignment="Center" RenderOptions.BitmapScalingMode="HighQuality"/>

                  <Border Grid.Column="2" CornerRadius="8" Padding="7,2.5" VerticalAlignment="Center" Margin="0,0,10,0">
                    <Border.Style>
                      <Style TargetType="Border">
                        <Setter Property="Background" Value="#1B1E24"/>
                        <Style.Triggers>
                          <DataTrigger Binding="{Binding SevKey}" Value="Safe">
                            <Setter Property="Background" Value="#12301F"/>
                          </DataTrigger>
                          <DataTrigger Binding="{Binding SevKey}" Value="Caution">
                            <Setter Property="Background" Value="#33260C"/>
                          </DataTrigger>
                          <DataTrigger Binding="{Binding SevKey}" Value="Never">
                            <Setter Property="Background" Value="#35171B"/>
                          </DataTrigger>
                        </Style.Triggers>
                      </Style>
                    </Border.Style>
                    <TextBlock Text="{Binding SevLabel}" FontSize="9" FontWeight="SemiBold">
                      <TextBlock.Style>
                        <Style TargetType="TextBlock">
                          <Setter Property="Foreground" Value="#A6ACB6"/>
                          <Style.Triggers>
                            <DataTrigger Binding="{Binding SevKey}" Value="Safe">
                              <Setter Property="Foreground" Value="#3DD68C"/>
                            </DataTrigger>
                            <DataTrigger Binding="{Binding SevKey}" Value="Caution">
                              <Setter Property="Foreground" Value="#FFB020"/>
                            </DataTrigger>
                            <DataTrigger Binding="{Binding SevKey}" Value="Never">
                              <Setter Property="Foreground" Value="#FF5C5C"/>
                            </DataTrigger>
                          </Style.Triggers>
                        </Style>
                      </TextBlock.Style>
                    </TextBlock>
                  </Border>

                  <StackPanel Grid.Column="3" VerticalAlignment="Center">
                    <TextBlock Text="{Binding Title}" FontSize="12.5" FontWeight="SemiBold" Foreground="#E8EAED" TextTrimming="CharacterEllipsis"/>
                    <TextBlock Text="{Binding Sub}" FontSize="10.5" Foreground="#7B8190" Margin="0,2,0,0" TextTrimming="CharacterEllipsis"/>
                  </StackPanel>

                  <TextBlock Grid.Column="4" Text="{Binding SizeText}" FontSize="11.5" FontWeight="SemiBold"
                             Foreground="#B9BEC8" VerticalAlignment="Center" Margin="10,0,4,0"/>
                </Grid>
              </DataTemplate>
            </ListBox.ItemTemplate>
          </ListBox>
        </Border>
      </Grid>

      <!-- Right: detail -->
      <Border Grid.Column="2" Background="#EB101317" CornerRadius="13" Padding="16" Margin="14,0,0,0">
        <ScrollViewer VerticalScrollBarVisibility="Auto" HorizontalScrollBarVisibility="Disabled">
          <StackPanel>
            <TextBlock x:Name="DetailEmpty" Text="Выберите пункт в списке, чтобы увидеть подробности: что это, можно ли удалять и как поступить правильно."
                       TextWrapping="Wrap" FontSize="12" Foreground="#7B8190" LineHeight="19"/>

            <StackPanel x:Name="DetailBody" Visibility="Collapsed">
              <Border x:Name="DetailBadge" CornerRadius="8" Padding="8,3.5" HorizontalAlignment="Left" Background="#12301F">
                <TextBlock x:Name="DetailBadgeText" Text="БЕЗОПАСНО" FontSize="9" FontWeight="SemiBold" Foreground="#3DD68C"/>
              </Border>
              <TextBlock x:Name="DetailTitle" Text="" FontSize="16" FontWeight="Bold" Foreground="#E8EAED"
                         TextWrapping="Wrap" Margin="0,10,0,0"/>
              <TextBlock x:Name="DetailCategory" Text="" FontSize="10.5" Foreground="#707682" Margin="0,3,0,0"/>

              <TextBlock Text="ЧТО ЭТО" FontSize="9.5" FontWeight="SemiBold" Foreground="#707682" Margin="0,16,0,5"/>
              <TextBlock x:Name="DetailWhat" Text="" TextWrapping="Wrap" FontSize="12" Foreground="#C6CBD3" LineHeight="19"/>

              <TextBlock Text="КАК ПОСТУПИТЬ" FontSize="9.5" FontWeight="SemiBold" Foreground="#707682" Margin="0,16,0,5"/>
              <Border Background="#EB14161A" CornerRadius="9" Padding="11">
                <TextBlock x:Name="DetailHow" Text="" TextWrapping="Wrap" FontSize="11.5" Foreground="#C6CBD3" LineHeight="18"/>
              </Border>

              <TextBlock Text="РАСПОЛОЖЕНИЕ" FontSize="9.5" FontWeight="SemiBold" Foreground="#707682" Margin="0,16,0,5"/>
              <Border Background="#0B0D10" CornerRadius="9" Padding="11" BorderThickness="1" BorderBrush="#1B1E24">
                <TextBlock x:Name="DetailPath" Text="" TextWrapping="Wrap" FontFamily="Consolas" FontSize="10.5" Foreground="#9AA1AC"/>
              </Border>

              <TextBlock x:Name="DetailSize" Text="" FontSize="10.5" Foreground="#707682" Margin="0,10,0,0"/>
            </StackPanel>
          </StackPanel>
        </ScrollViewer>
      </Border>
    </Grid>

    <!-- ===== MONITOR PAGE (отдельный экран) ===== -->
    <Grid x:Name="MonitorPage" Grid.Row="0" Grid.RowSpan="5" Background="#090A0C" Visibility="Collapsed">
      <Grid.RowDefinitions>
        <RowDefinition Height="76"/>
        <RowDefinition Height="*"/>
        <RowDefinition Height="34"/>
      </Grid.RowDefinitions>

      <!-- шапка монитора -->
      <Grid Grid.Row="0" Background="#EB090A0C">
        <Grid Margin="22,0,22,0">
          <Grid.ColumnDefinitions>
            <ColumnDefinition Width="*"/>
            <ColumnDefinition Width="Auto"/>
          </Grid.ColumnDefinitions>
          <StackPanel Grid.Column="0" Orientation="Horizontal" VerticalAlignment="Center">
            <Image x:Name="LogoImg2" Width="42" Height="42" Stretch="Uniform" VerticalAlignment="Center"/>
            <StackPanel Margin="13,0,0,0" VerticalAlignment="Center">
              <TextBlock Text="NEXOR · МОНИТОРИНГ" FontSize="20" FontWeight="Bold" Foreground="#E8EAED"/>
              <TextBlock x:Name="MonSubtitle" Text="живые показатели системы" FontSize="10.5" Foreground="#8A8F98" Margin="0,1,0,0"/>
            </StackPanel>
          </StackPanel>
          <StackPanel Grid.Column="1" Orientation="Horizontal" HorizontalAlignment="Right" VerticalAlignment="Center">
            <TextBlock x:Name="MonClock" Text="" FontSize="11" Foreground="#707682" VerticalAlignment="Center" Margin="0,0,14,0"/>
            <Button x:Name="BtnMonBack" Style="{StaticResource Btn}" Content="← Назад" MinWidth="104"/>
          </StackPanel>
        </Grid>
      </Grid>

      <!-- тело: слева показатели, справа сведения, в центре атом -->
      <Grid Grid.Row="1" Margin="22,14,22,0">
        <Grid.ColumnDefinitions>
          <ColumnDefinition Width="330"/>
          <ColumnDefinition Width="*"/>
          <ColumnDefinition Width="330"/>
        </Grid.ColumnDefinitions>

        <!-- ЛЕВО: процессор + память -->
        <ScrollViewer Grid.Column="0" VerticalScrollBarVisibility="Auto" HorizontalScrollBarVisibility="Disabled" Margin="0,0,12,0">
          <StackPanel>
            <!-- CPU -->
            <Border Background="#EB101317" CornerRadius="13" BorderBrush="#1F2228" BorderThickness="1" Padding="15,13">
              <StackPanel>
                <StackPanel Orientation="Horizontal">
                  <TextBlock Text="&#x25CF;" FontSize="13" Foreground="#9BA3AE" Margin="0,0,8,0"/>
                  <TextBlock Text="ПРОЦЕССОР" FontSize="9.5" FontWeight="SemiBold" Foreground="#707682" VerticalAlignment="Center"/>
                </StackPanel>
                <StackPanel Orientation="Horizontal" Margin="0,9,0,0">
                  <StackPanel>
                    <TextBlock x:Name="MonCpuVal" Text="—" FontSize="34" FontWeight="Bold" Foreground="#E8EAED"/>
                    <TextBlock x:Name="MonCpuTemp" Text="темп. —" FontSize="11" Foreground="#8A8F98" Margin="0,2,0,0"/>
                  </StackPanel>
                  <Grid Width="74" Height="74" Margin="14,0,0,0" HorizontalAlignment="Right">
                    <Ellipse Stroke="#1F2228" StrokeThickness="6" Fill="Transparent"/>
                    <Ellipse x:Name="MonCpuArc" Stroke="#9BA3AE" StrokeThickness="6" Fill="Transparent"
                             StrokeStartLineCap="Round" StrokeEndLineCap="Round" RenderTransformOrigin="0.5,0.5">
                      <Ellipse.RenderTransform><RotateTransform Angle="-90"/></Ellipse.RenderTransform>
                    </Ellipse>
                  </Grid>
                </StackPanel>
                <Grid Height="16">
                  <TextBlock x:Name="MonCpuName" Text="—" FontSize="10" Foreground="#707682" TextTrimming="CharacterEllipsis" VerticalAlignment="Center"/>
                </Grid>
                <TextBlock x:Name="MonCpuFreq" Text="" FontSize="10" Foreground="#565B63" Margin="0,1,0,0"/>
              </StackPanel>
            </Border>

            <!-- RAM -->
            <Border Background="#EB101317" CornerRadius="13" BorderBrush="#1F2228" BorderThickness="1" Padding="15,13" Margin="0,10,0,0">
              <StackPanel>
                <StackPanel Orientation="Horizontal">
                  <TextBlock Text="&#x25AA;" FontSize="13" Foreground="#9BA3AE" Margin="0,0,8,0"/>
                  <TextBlock Text="ОПЕРАТИВНАЯ ПАМЯТЬ" FontSize="9.5" FontWeight="SemiBold" Foreground="#707682" VerticalAlignment="Center"/>
                </StackPanel>
                <StackPanel Orientation="Horizontal" Margin="0,9,0,0">
                  <StackPanel>
                    <TextBlock x:Name="MonRamVal" Text="—" FontSize="34" FontWeight="Bold" Foreground="#E8EAED"/>
                    <TextBlock x:Name="MonRamUsed" Text="—" FontSize="11" Foreground="#8A8F98" Margin="0,2,0,0"/>
                  </StackPanel>
                </StackPanel>
                <Border Height="7" Background="#1A1D22" CornerRadius="4" Margin="0,10,0,0">
                  <Border x:Name="MonRamBar" Background="#9BA3AE" CornerRadius="4" HorizontalAlignment="Left" Width="0"/>
                </Border>
                <TextBlock x:Name="MonRamSlots" Text="" FontSize="10" Foreground="#565B63" Margin="0,8,0,0" TextWrapping="Wrap"/>
              </StackPanel>
            </Border>

            <!-- диск C -->
            <Border Background="#EB101317" CornerRadius="13" BorderBrush="#1F2228" BorderThickness="1" Padding="15,13" Margin="0,10,0,0">
              <StackPanel>
                <StackPanel Orientation="Horizontal">
                  <TextBlock Text="&#x25A0;" FontSize="13" Foreground="#9BA3AE" Margin="0,0,8,0"/>
                  <TextBlock Text="ДИСК" FontSize="9.5" FontWeight="SemiBold" Foreground="#707682" VerticalAlignment="Center"/>
                </StackPanel>
                <StackPanel Orientation="Horizontal" Margin="0,9,0,0">
                  <StackPanel>
                    <TextBlock x:Name="MonDiskVal" Text="—" FontSize="34" FontWeight="Bold" Foreground="#E8EAED"/>
                    <TextBlock x:Name="MonDiskInfo" Text="—" FontSize="11" Foreground="#8A8F98" Margin="0,2,0,0"/>
                  </StackPanel>
                </StackPanel>
                <Border Height="7" Background="#1A1D22" CornerRadius="4" Margin="0,10,0,0">
                  <Border x:Name="MonDiskBar" Background="#9BA3AE" CornerRadius="4" HorizontalAlignment="Left" Width="0"/>
                </Border>
                <StackPanel x:Name="MonDiskList" Margin="0,9,0,0"/>
              </StackPanel>
            </Border>
          </StackPanel>
        </ScrollViewer>

        <!-- ЦЕНТР: сведения о системе + атом -->
        <Grid Grid.Column="1">
          <Grid.RowDefinitions>
            <RowDefinition Height="*"/>
            <RowDefinition Height="Auto"/>
          </Grid.RowDefinitions>
          <Border Grid.Row="0" Background="#EB101317" CornerRadius="13" BorderBrush="#1F2228" BorderThickness="1" Padding="20,16">
            <ScrollViewer VerticalScrollBarVisibility="Auto" HorizontalScrollBarVisibility="Disabled">
              <StackPanel x:Name="MonSystemInfo"/>
            </ScrollViewer>
          </Border>
          <Grid Grid.Row="1" Height="120" Margin="0,10,0,0" IsHitTestVisible="False" Opacity="0.55">
            <Ellipse Stroke="#3A4048" StrokeThickness="1.4" Width="300" Height="112" HorizontalAlignment="Center" VerticalAlignment="Center"/>
            <Ellipse Stroke="#3A4048" StrokeThickness="1.4" Width="300" Height="112" HorizontalAlignment="Center" VerticalAlignment="Center">
              <Ellipse.RenderTransform><RotateTransform Angle="60"/></Ellipse.RenderTransform>
            </Ellipse>
            <Ellipse Stroke="#3A4048" StrokeThickness="1.4" Width="300" Height="112" HorizontalAlignment="Center" VerticalAlignment="Center">
              <Ellipse.RenderTransform><RotateTransform Angle="120"/></Ellipse.RenderTransform>
            </Ellipse>
            <Ellipse Fill="#5A626C" Width="7" Height="7" HorizontalAlignment="Center" VerticalAlignment="Center"/>
          </Grid>
        </Grid>

        <!-- ПРАВО: видеокарта + сеть -->
        <ScrollViewer Grid.Column="2" VerticalScrollBarVisibility="Auto" HorizontalScrollBarVisibility="Disabled" Margin="12,0,0,0">
          <StackPanel>
            <!-- GPU -->
            <Border Background="#EB101317" CornerRadius="13" BorderBrush="#1F2228" BorderThickness="1" Padding="15,13">
              <StackPanel>
                <StackPanel Orientation="Horizontal">
                  <TextBlock Text="&#x25C6;" FontSize="13" Foreground="#9BA3AE" Margin="0,0,8,0"/>
                  <TextBlock Text="ВИДЕОКАРТА" FontSize="9.5" FontWeight="SemiBold" Foreground="#707682" VerticalAlignment="Center"/>
                </StackPanel>
                <StackPanel Orientation="Horizontal" Margin="0,9,0,0">
                  <StackPanel>
                    <TextBlock x:Name="MonGpuVal" Text="—" FontSize="34" FontWeight="Bold" Foreground="#E8EAED"/>
                    <TextBlock x:Name="MonGpuTemp" Text="темп. —" FontSize="11" Foreground="#8A8F98" Margin="0,2,0,0"/>
                  </StackPanel>
                  <Grid Width="74" Height="74" Margin="14,0,0,0" HorizontalAlignment="Right">
                    <Ellipse Stroke="#1F2228" StrokeThickness="6" Fill="Transparent"/>
                    <Ellipse x:Name="MonGpuArc" Stroke="#9BA3AE" StrokeThickness="6" Fill="Transparent"
                             StrokeStartLineCap="Round" StrokeEndLineCap="Round" RenderTransformOrigin="0.5,0.5">
                      <Ellipse.RenderTransform><RotateTransform Angle="-90"/></Ellipse.RenderTransform>
                    </Ellipse>
                  </Grid>
                </StackPanel>
                <TextBlock x:Name="MonGpuName" Text="—" FontSize="10" Foreground="#707682" Margin="0,4,0,0" TextWrapping="Wrap"/>
                <TextBlock x:Name="MonGpuVram" Text="" FontSize="10" Foreground="#565B63" Margin="0,3,0,0"/>
              </StackPanel>
            </Border>

            <!-- сеть -->
            <Border Background="#EB101317" CornerRadius="13" BorderBrush="#1F2228" BorderThickness="1" Padding="15,13" Margin="0,10,0,0">
              <StackPanel>
                <StackPanel Orientation="Horizontal">
                  <TextBlock Text="&#x2195;" FontSize="13" Foreground="#9BA3AE" Margin="0,0,8,0"/>
                  <TextBlock Text="СЕТЬ" FontSize="9.5" FontWeight="SemiBold" Foreground="#707682" VerticalAlignment="Center"/>
                </StackPanel>
                <TextBlock x:Name="MonNetVal" Text="—" FontSize="22" FontWeight="Bold" Foreground="#E8EAED" Margin="0,8,0,0"/>
                <TextBlock x:Name="MonNetInfo" Text="" FontSize="10" Foreground="#565B63" Margin="0,3,0,0" TextWrapping="Wrap"/>
              </StackPanel>
            </Border>

            <!-- аптайм -->
            <Border Background="#EB101317" CornerRadius="13" BorderBrush="#1F2228" BorderThickness="1" Padding="15,13" Margin="0,10,0,0">
              <StackPanel>
                <StackPanel Orientation="Horizontal">
                  <TextBlock Text="&#x25CB;" FontSize="13" Foreground="#9BA3AE" Margin="0,0,8,0"/>
                  <TextBlock Text="ВРЕМЯ РАБОТЫ" FontSize="9.5" FontWeight="SemiBold" Foreground="#707682" VerticalAlignment="Center"/>
                </StackPanel>
                <TextBlock x:Name="MonUptime" Text="—" FontSize="18" FontWeight="Bold" Foreground="#E8EAED" Margin="0,8,0,0"/>
                <TextBlock x:Name="MonProcesses" Text="" FontSize="10" Foreground="#565B63" Margin="0,3,0,0"/>
              </StackPanel>
            </Border>
          </StackPanel>
        </ScrollViewer>
      </Grid>

      <!-- подвал монитора -->
      <Grid Grid.Row="2" Margin="22,6,22,0">
        <TextBlock x:Name="MonFoot" Text="датчики обновляются каждую секунду" FontSize="10.5" Foreground="#565B63" VerticalAlignment="Center"/>
        <TextBlock x:Name="MonHint" FontSize="10.5" Foreground="#565B63" HorizontalAlignment="Right" VerticalAlignment="Center"/>
      </Grid>
    </Grid>

    <!-- ===== Status bar ===== -->
    <Grid x:Name="MainStatusBar" Grid.Row="4" Margin="22,6,22,0">
      <TextBlock x:Name="TxtStatus" Text="Готово" FontSize="10.5" Foreground="#565B63" VerticalAlignment="Center"/>
      <TextBlock x:Name="TxtAdmin" FontSize="10.5" Foreground="#565B63" HorizontalAlignment="Right" VerticalAlignment="Center"/>
    </Grid>
  </Grid>
</Window>
'@

$win = [Windows.Markup.XamlReader]::Load((New-Object System.Xml.XmlNodeReader $xaml))

# window + taskbar icon
$iconPath = Join-Path $appDir 'NEXOR.ico'
if (Test-Path -LiteralPath $iconPath) {
    try {
        $bmp = New-Object Windows.Media.Imaging.BitmapImage
        $bmp.BeginInit()
        $bmp.UriSource = [Uri]::new($iconPath)
        $bmp.CacheOption = [Windows.Media.Imaging.BitmapCacheOption]::OnLoad
        $bmp.EndInit()
        $win.Icon = $bmp
    } catch {}
}

# ярлык на рабочий стол: только в портативном режиме (нет nexor.cfg).
# В установленном режиме ярлык создаёт/настраивает установщик по выбору пользователя.
$launcherExe = Join-Path $appDir 'NEXOR.exe'
if ((Test-Path -LiteralPath $launcherExe) -and (-not (Test-Path -LiteralPath $nexorCfg))) {
    try {
        $deskLnk = [IO.Path]::Combine([Environment]::GetFolderPath('Desktop'), 'NEXOR.lnk')
        if (-not (Test-Path -LiteralPath $deskLnk)) {
            $wsh = New-Object -ComObject WScript.Shell
            $sc = $wsh.CreateShortcut($deskLnk)
            $sc.TargetPath = $launcherExe
            $sc.WorkingDirectory = $appDir
            if (Test-Path -LiteralPath $iconPath) { $sc.IconLocation = $iconPath + ',0' }
            $sc.Description = 'NEXOR - аудит и чистка системы'
            $sc.Save()
        }
    } catch {}
}

function G($n) { $win.FindName($n) }

# Лог событий: помогает понять, что происходило, если что-то пошло не так.
$Global:NexorLogPath = Join-Path $env:LOCALAPPDATA 'NEXOR\nexor.log'
function Log-Nexor([string]$text) {
    try {
        $dir = Split-Path -Parent $Global:NexorLogPath
        if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
        [System.IO.File]::AppendAllText($Global:NexorLogPath, (Get-Date -Format 'yyyy-MM-dd HH:mm:ss') + '  ' + $text + "`r`n")
    } catch {}
}
Log-Nexor '=== NEXOR запущен ==='

# Логотип в заголовке: PNG встроен в скрипт base64, чтобы не зависеть от внешних файлов.
$LogoB64 = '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'
try {
    $logoBytes = [Convert]::FromBase64String($LogoB64)
    $logoMs = New-Object System.IO.MemoryStream(,$logoBytes)
    $logoBmp = New-Object System.Windows.Media.Imaging.BitmapImage
    $logoBmp.BeginInit()
    $logoBmp.StreamSource = $logoMs
    $logoBmp.CacheOption = [System.Windows.Media.Imaging.BitmapCacheOption]::OnLoad
    $logoBmp.EndInit()
    $logoBmp.Freeze()
    $LogoImg = G 'LogoImg'
    $LogoImg2 = G 'LogoImg2'
    if ($LogoImg) { $LogoImg.Source = $logoBmp }
    if ($LogoImg2) { $LogoImg2.Source = $logoBmp }
} catch { }

$ListFindings = G 'ListFindings'
$TxtPhase = G 'TxtPhase'
$ProgressRail = G 'ProgressRail'
$ProgressFill = G 'ProgressFill'
$StatSafe = G 'StatSafe'; $StatSafeSize = G 'StatSafeSize'; $TxtLifetime = G 'TxtLifetime'
$StatCaution = G 'StatCaution'; $StatCautionSize = G 'StatCautionSize'
$StatNever = G 'StatNever'
$StatSelected = G 'StatSelected'; $StatSelectedSize = G 'StatSelectedSize'
$TxtStatus = G 'TxtStatus'; $TxtAdmin = G 'TxtAdmin'
$MainStatusBar = G 'MainStatusBar'
$BtnDelete = G 'BtnDelete'; $BtnOpen = G 'BtnOpen'; $BtnRecycle = G 'BtnRecycle'
$BtnService = G 'BtnService'; $BtnServiceOn = G 'BtnServiceOn'; $BtnUninstall = G 'BtnUninstall'
$BtnScanAll = G 'BtnScanAll'; $BtnJunk = G 'BtnJunk'; $BtnServices = G 'BtnServices'
$BtnApps = G 'BtnApps'; $BtnReport = G 'BtnReport'; $BtnMap = G 'BtnMap'
$BtnGames = G 'BtnGames'; $BtnMisc = G 'BtnMisc'
$BtnSettings = G 'BtnSettings'
$TxtSearch = G 'TxtSearch'; $BtnSort = G 'BtnSort'
$BtnRunSection = G 'BtnRunSection'
$TxtSection = G 'TxtSection'; $TxtSectionHint = G 'TxtSectionHint'
$ChkAll = G 'ChkAll'
$ChkShowInfo = G 'ChkShowInfo'
$DetailEmpty = G 'DetailEmpty'; $DetailBody = G 'DetailBody'
$DetailBadge = G 'DetailBadge'; $DetailBadgeText = G 'DetailBadgeText'
$DetailTitle = G 'DetailTitle'; $DetailCategory = G 'DetailCategory'
$DetailWhat = G 'DetailWhat'; $DetailHow = G 'DetailHow'
$DetailPath = G 'DetailPath'; $DetailSize = G 'DetailSize'
$ListHeader = G 'ListHeader'
$FAll = G 'FAll'; $FSafe = G 'FSafe'; $FCaution = G 'FCaution'; $FNever = G 'FNever'
$CategoryFilter = G 'CategoryFilter'; $CatHint = G 'CatHint'
$Global:CategoryFilter = $CategoryFilter
$Global:FilterCat = ''

$sevMeta = @{
    Safe    = @{ Label = 'БЕЗОПАСНО'; Bg = '#12301F'; Fg = '#3DD68C' }
    Caution = @{ Label = 'ПРОВЕРИТЬ'; Bg = '#33260C'; Fg = '#FFB020' }
    Never   = @{ Label = 'НЕ УДАЛЯТЬ'; Bg = '#35171B'; Fg = '#FF5C5C' }
    Info    = @{ Label = 'СПРАВКА'; Bg = '#1B1E24'; Fg = '#A6ACB6' }
}

function Brush([string]$hex) {
    return (New-Object Windows.Media.SolidColorBrush ([Windows.Media.ColorConverter]::ConvertFromString($hex)))
}

# Файл занят работающей программой? Открываем на запись с запретом общего
# доступа: если не открылся — файл используется, его молча пропускаем.
function Test-NexorFileBusy {
    param([string]$Path)
    if (-not $Path) { return $false }
    try {
        $fs = [System.IO.File]::Open($Path, 'Open', 'ReadWrite', 'None')
        $fs.Close()
        $fs.Dispose()
        return $false
    } catch [System.IO.FileNotFoundException] { return $false }
      catch [System.IO.DirectoryNotFoundException] { return $false }
      catch [System.IO.IOException] { return $true }
      catch { return $false }
}

# Отправить один путь в Корзину тихо (без окон). $true — если пути больше нет.
function Remove-NexorPathToRecycle {
    param([string]$Path)
    if (-not $Path) { return $true }
    if (-not (Test-Path -LiteralPath $Path)) { return $true }
    try {
        # Атрибут «только чтение» мешает удалению — снимаем у файлов.
        try {
            $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
            if (-not $item.PSIsContainer -and ($item.Attributes -band [System.IO.FileAttributes]::ReadOnly)) {
                $item.Attributes = $item.Attributes -bxor [System.IO.FileAttributes]::ReadOnly
            }
        } catch {}
        if ($Path.Length -gt 250) {
            # Длинные пути оболочка не понимает — запасной вариант.
            if (Test-Path -LiteralPath $Path -PathType Container) {
                [Microsoft.VisualBasic.FileIO.FileSystem]::DeleteDirectory($Path, [Microsoft.VisualBasic.FileIO.UIOption]::OnlyErrorDialogs, [Microsoft.VisualBasic.FileIO.RecycleOption]::SendToRecycleBin, [Microsoft.VisualBasic.FileIO.UICancelOption]::DoNothing)
            } else {
                [Microsoft.VisualBasic.FileIO.FileSystem]::DeleteFile($Path, [Microsoft.VisualBasic.FileIO.UIOption]::OnlyErrorDialogs, [Microsoft.VisualBasic.FileIO.RecycleOption]::SendToRecycleBin, [Microsoft.VisualBasic.FileIO.UICancelOption]::DoNothing)
            }
        } else {
            [void][Nexor.ShellFs]::Delete($Path)
        }
        return (-not (Test-Path -LiteralPath $Path))
    } catch { return (-not (Test-Path -LiteralPath $Path)) }
}

# Значок игры: берём иконку главного .exe в папке игры. Для больших игр
# рекурсия ограничена тремя уровнями, служебные exe (установщики, античиты,
# консоли) отбрасываются — иначе у CS2/Dota побеждал бы vconsole2.exe.
function Get-NexorGameIcon {
    param([string]$Dir)
    if (-not $Dir -or -not [System.IO.Directory]::Exists($Dir)) { return $null }
    try {
        Add-Type -AssemblyName System.Drawing -ErrorAction SilentlyContinue
        $exes = @(Get-ChildItem -LiteralPath $Dir -Recurse -Depth 3 -File -Filter '*.exe' -Force -ErrorAction SilentlyContinue |
                  Where-Object {
                      $_.Length -ge 300KB -and
                      $_.Name -notmatch '(?i)(unins|setup|install|vcredist|dxsetup|vconsole|crash|helper|report|launcher|eac|anticheat|battleye|service|updater|redist)'
                  })
        if ($exes.Count -eq 0) { return $null }
        $best = $exes | Sort-Object Length -Descending | Select-Object -First 1
        $ico = [System.Drawing.Icon]::ExtractAssociatedIcon($best.FullName)
        if ($null -eq $ico) { return $null }
        $src = [System.Windows.Interop.Imaging]::CreateBitmapSourceFromHIcon(
            $ico.Handle,
            [System.Windows.Int32Rect]::Empty,
            [System.Windows.Media.Imaging.BitmapSizeOptions]::FromEmptyOptions())
        $ico.Dispose()
        if ($src) { $src.Freeze() }
        return $src
    } catch { return $null }
}

$Global:AllRows = New-Object System.Collections.ArrayList
$Global:FilterSev = 'All'
$Global:ShowInfo = $false
$Global:SearchText = ''
$Global:SortMode = 'size-desc'
$Global:RowsForUi = New-Object System.Collections.ObjectModel.ObservableCollection[object]
$Global:SuppressCheckEvent = $false
$ListFindings.ItemsSource = $Global:RowsForUi

# ---- selection accounting ----
function Update-SelectionStats {
    # Считаем только текущий раздел: чужие отмеченные строки не должны
    # попасть под «Удалить» и не должны пугать счётчиком.
    $sectionRows = @(Get-SectionRows ([string]$Global:Section))
    $checked = @($sectionRows | Where-Object { $_.IsChecked })
    $del = @($checked | Where-Object { $_.CanDelete })
    $StatSelected.Text = [string]$checked.Count
    if ($checked.Count -eq 0) {
        $StatSelectedSize.Text = 'ничего не выбрано'
        $BtnDelete.IsEnabled = $false
    } else {
        [long]$b = 0
        foreach ($s in $del) { $b += [long]$s.SizeBytes }
        if ($del.Count -eq 0) { $StatSelectedSize.Text = 'отмечено для действий' }
        elseif ($b -gt 0) { $StatSelectedSize.Text = 'освободит ' + (Format-Size $b) }
        else { $StatSelectedSize.Text = 'объём меньше 1 КБ' }
        $BtnDelete.IsEnabled = ($del.Count -gt 0)
    }
    $safeRows = @($sectionRows | Where-Object { $_.CanDelete -and $_.AutoCheck })
    $checkedSafe = @($safeRows | Where-Object { $_.IsChecked })
    $Global:SuppressCheckEvent = $true
    if ($safeRows.Count -gt 0 -and $checkedSafe.Count -eq $safeRows.Count) { $ChkAll.IsChecked = $true }
    elseif ($checkedSafe.Count -eq 0) { $ChkAll.IsChecked = $false }
    else { $ChkAll.IsChecked = $null }
    $Global:SuppressCheckEvent = $false
}

function Update-Stats {
    # Сводка — по текущему разделу, чтобы цифры совпадали со списком.
    $sectionRows = @(Get-SectionRows ([string]$Global:Section))
    $safe = @($sectionRows | Where-Object { $_.SevKey -eq 'Safe' })
    $caution = @($sectionRows | Where-Object { $_.SevKey -eq 'Caution' })
    $never = @($sectionRows | Where-Object { $_.SevKey -eq 'Never' })
    $safeB = ($safe | Measure-Object -Property SizeBytes -Sum).Sum
    $cautionB = ($caution | Measure-Object -Property SizeBytes -Sum).Sum
    if ($null -eq $safeB) { $safeB = 0 }
    if ($null -eq $cautionB) { $cautionB = 0 }
    $StatSafe.Text = [string]$safe.Count
    $StatSafeSize.Text = if ($safeB -gt 0) { 'можно освободить ' + (Format-Size $safeB) } else { 'пусто' }
    $StatCaution.Text = [string]$caution.Count
    $StatCautionSize.Text = if ($cautionB -gt 0) { 'объём ' + (Format-Size $cautionB) } else { 'нет объёма' }
    $StatNever.Text = [string]$never.Count
    Update-SelectionStats
}

# ---- detail pane ----
function Show-Detail {
    param($row)
    if ($null -eq $row) {
        $DetailEmpty.Visibility = 'Visible'
        $DetailBody.Visibility = 'Collapsed'
        $BtnOpen.IsEnabled = $false
        $BtnUninstall.Visibility = 'Collapsed'
        $BtnUninstall.IsEnabled = $false
        return
    }
    $DetailEmpty.Visibility = 'Collapsed'
    $DetailBody.Visibility = 'Visible'
    $m = $sevMeta[$row.SevKey]
    $DetailBadge.Background = Brush $m.Bg
    $DetailBadgeText.Foreground = Brush $m.Fg
    $DetailBadgeText.Text = $m.Label
    $DetailTitle.Text = $row.Title
    $DetailCategory.Text = $row.Category
    $DetailWhat.Text = $row.Detail
    $DetailHow.Text = $row.How
    $DetailPath.Text = if ($row.Path -and $row.Path.Trim().Length -gt 0) { $row.Path } else { '—' }
    $DetailSize.Text = if ($row.SizeBytes -gt 0) { 'Занимает: ' + (Format-Size $row.SizeBytes) } else { '' }

    $firstPath = ($row.Path -split "`n")[0]
    $exists = ($firstPath -and ($firstPath -notmatch '→') -and (Test-Path -LiteralPath $firstPath -ErrorAction SilentlyContinue))
    $BtnOpen.IsEnabled = ([bool]$exists) -or ($null -ne $row.Meta)

    # service / program actions show up only for the matching row type
    # службы включаются/отключаются кнопками внизу — они работают по галочкам
    $BtnUninstall.Visibility = 'Collapsed'
    $BtnUninstall.IsEnabled = $false
    if ($row.Meta) {
        if ($row.Meta.Kind -eq 'App' -or $row.Meta.Kind -eq 'Appx') {
            $BtnUninstall.Visibility = 'Visible'
            $BtnUninstall.Content = if ($row.Meta.BuiltIn) { 'Удалить приложение' } else { 'Удалить программу' }
            $BtnUninstall.IsEnabled = $true
        }
    }
}

$ListFindings.Add_SelectionChanged({
    Show-Detail $ListFindings.SelectedItem
})

# ---- filtering ----
function Apply-Filter {
    param([string]$mode)
    $Global:FilterSev = $mode
    $Global:RowsForUi.Clear()
    # Только строки текущего раздела-вкладки: чужие находки в списке не мешают.
    $src = @(Get-SectionRows ([string]$Global:Section))
    if ($mode -ne 'All') { $src = @($src | Where-Object { $_.SevKey -eq $mode }) }
    if ($Global:FilterCat) { $src = @($src | Where-Object { $_.Category -eq $Global:FilterCat }) }
    # Справка (список программ, диски) по умолчанию скрыта — иначе настоящие
    # находки тонут в двух сотнях строк «Установлена: …».
    $hiddenInfo = 0
    if (-not $Global:ShowInfo) {
        $hiddenInfo = @($src | Where-Object { $_.SevKey -eq 'Info' }).Count
        $src = @($src | Where-Object { $_.SevKey -ne 'Info' })
    }
    $order = @{ 'Safe' = 0; 'Caution' = 1; 'Never' = 2; 'Info' = 3 }
    # Поиск по названию, пути, типу и описанию.
    if ($Global:SearchText) {
        $q = [string]$Global:SearchText
        $src = @($src | Where-Object {
            ($_.Title -like ('*' + $q + '*')) -or ($_.Category -like ('*' + $q + '*')) -or
            ($_.Path -like ('*' + $q + '*')) -or ($_.Detail -like ('*' + $q + '*'))
        })
    }
    $sorted = switch ([string]$Global:SortMode) {
        'size-asc' { @($src | Sort-Object -Property SizeBytes) }
        'name'     { @($src | Sort-Object -Property Title) }
        'sev'      { @($src | Sort-Object @{ Expression = { $order[$_.SevKey] } }, @{ Expression = { $_.SizeBytes }; Descending = $true }) }
        default    { @($src | Sort-Object @{ Expression = { $order[$_.SevKey] } }, @{ Expression = { $_.SizeBytes }; Descending = $true }) }
    }
    foreach ($r in $sorted) {
        $Global:RowsForUi.Add($r)
    }
    $hdr = 'НАХОДКИ · ' + $Global:RowsForUi.Count
    if ($Global:FilterCat) { $hdr = 'НАХОДКИ · ' + $Global:FilterCat + ' · ' + $Global:RowsForUi.Count }
    if ($hiddenInfo -gt 0) { $hdr = $hdr + '  ·  справка скрыта: ' + $hiddenInfo }
    $ListHeader.Text = $hdr
    $BtnOpen.IsEnabled = $false
    $DetailEmpty.Visibility = 'Visible'
    $DetailBody.Visibility = 'Collapsed'
    Update-SelectionStats
}

# ---- filter by item type (category) ----
function Update-CategoryFilter {
    # У WrapPanel нет метода Clear — убираем кнопки по одной.
    while ($Global:CategoryFilter.Children.Count -gt 0) { $Global:CategoryFilter.Children.RemoveAt(0) }
    $cats = @(Get-SectionRows ([string]$Global:Section) | ForEach-Object { [string]$_.Category } | Where-Object { $_ } | Sort-Object -Unique)
    # Один тип — фильтр не нужен, вкладка и так про него.
    if ($cats.Count -le 1) {
        $Global:FilterCat = ''
        $CatHint.Visibility = 'Visible'
        $CatHint.Text = if ($cats.Count -eq 0) { 'фильтр по типу появится после проверки раздела' } else { 'в этом разделе один тип находок' }
        $CategoryFilter.Visibility = 'Collapsed'
        return
    }
    # При смене раздела прежний фильтр по типу мог остаться от другого набора.
    if ($Global:FilterCat -and ($cats -notcontains $Global:FilterCat)) { $Global:FilterCat = '' }
    $CatHint.Visibility = 'Collapsed'
    $CategoryFilter.Visibility = 'Visible'
    $all = New-Object System.Windows.Controls.Button
    $all.Style = $win.FindResource('Chip')
    $all.Content = 'Все типы'
    $all.Margin = New-Object System.Windows.Thickness(0, 0, 5, 5)
    $all.Tag = ''
    $all.Add_Click({ $Global:FilterCat = ''; Apply-Filter $Global:FilterSev; Update-Chips })
    [void]$Global:CategoryFilter.Children.Add($all)
    foreach ($c in $cats) {
        $b = New-Object System.Windows.Controls.Button
        $b.Style = $win.FindResource('Chip')
        $b.Content = $c
        $b.Margin = New-Object System.Windows.Thickness(0, 0, 5, 5)
        $b.Tag = $c
        $b.Add_Click({ param($s, $e) $Global:FilterCat = [string]$s.Tag; Apply-Filter $Global:FilterSev; Update-Chips })
        [void]$Global:CategoryFilter.Children.Add($b)
    }
    Update-Chips
}

# ---- filter chips ----
function Update-Chips {
    foreach ($n in 'FAll', 'FSafe', 'FCaution', 'FNever') {
        $b = G $n
        $b.Background = Brush '#14161A'
        $b.Foreground = Brush '#8A8F98'
    }
    $map = @{ 'All' = 'FAll'; 'Safe' = 'FSafe'; 'Caution' = 'FCaution'; 'Never' = 'FNever' }
    if ($Global:CategoryFilter) {
        foreach ($ch in @($Global:CategoryFilter.Children)) {
            $active = ([string]$ch.Tag -eq $Global:FilterCat)
            $ch.Background = Brush ($(if ($active) { '#20242B' } else { '#14161A' }))
            $ch.Foreground = Brush ($(if ($active) { '#E8EAED' } else { '#8A8F98' }))
        }
    }
    $activeName = $map[$Global:FilterSev]
    if (-not $activeName) { $activeName = 'FAll' }
    $ab = G $activeName
    $ab.Background = Brush '#20242B'
    $ab.Foreground = Brush '#E8EAED'
}

$FAll.Add_Click({ Apply-Filter 'All'; Update-Chips })
$FSafe.Add_Click({ Apply-Filter 'Safe'; Update-Chips })
$FCaution.Add_Click({ Apply-Filter 'Caution'; Update-Chips })
$FNever.Add_Click({ Apply-Filter 'Never'; Update-Chips })
$ChkShowInfo.Add_Click({
    $Global:ShowInfo = [bool]$ChkShowInfo.IsChecked
    Apply-Filter $Global:FilterSev
})

# ---- поиск и сортировка ----
$TxtSearch.Add_TextChanged({
    $Global:SearchText = ([string]$TxtSearch.Text).Trim()
    Apply-Filter $Global:FilterSev
})
$BtnSort.Add_Click({
    $modes = @('size-desc', 'size-asc', 'name', 'sev')
    $labels = @{ 'size-desc' = 'размер ↓'; 'size-asc' = 'размер ↑'; 'name' = 'название'; 'sev' = 'важность' }
    $i = [array]::IndexOf($modes, [string]$Global:SortMode)
    $Global:SortMode = $modes[($i + 1) % $modes.Count]
    $BtnSort.Content = $labels[$Global:SortMode]
    Apply-Filter $Global:FilterSev
})

# ---- история запусков ----
function Get-NexorHistoryPath {
    $dir = Join-Path $env:LOCALAPPDATA 'NEXOR'
    if (-not [System.IO.Directory]::Exists($dir)) { try { [void][System.IO.Directory]::CreateDirectory($dir) } catch {} }
    return (Join-Path $dir 'history.json')
}
function Add-NexorHistory {
    param($Entry)
    try {
        $path = Get-NexorHistoryPath
        $list = New-Object System.Collections.ArrayList
        if (Test-Path -LiteralPath $path) {
            # ConvertFrom-Json для массива возвращает Object[] — перечисляем его,
            # а не оборачиваем в @(): иначе массив попадёт в историю одним куском.
            try {
                $parsed = Get-Content -LiteralPath $path -Raw -Encoding UTF8 | ConvertFrom-Json
                foreach ($x in $parsed) { if ($x -and $x.kind) { [void]$list.Add($x) } }
            } catch {}
        }
        [void]$list.Add($Entry)
        while ($list.Count -gt 200) { $list.RemoveAt(0) }
        ($list | ConvertTo-Json -Depth 4) | Set-Content -LiteralPath $path -Encoding UTF8
    } catch {}
}
function Get-NexorOnboardedPath {
    $dir = Join-Path $env:LOCALAPPDATA 'NEXOR'
    if (-not [System.IO.Directory]::Exists($dir)) { try { [void][System.IO.Directory]::CreateDirectory($dir) } catch {} }
    return (Join-Path $dir 'onboarded.txt')
}

function Get-NexorLifetimeStats {
    $res = @{ Freed = [long]0; Scans = 0; Deletes = 0 }
    try {
        $p = Get-NexorHistoryPath
        if (Test-Path -LiteralPath $p) {
            $parsed = Get-Content -LiteralPath $p -Raw -Encoding UTF8 | ConvertFrom-Json
            foreach ($e in $parsed) {
                if (-not $e -or -not $e.kind) { continue }
                if ($e.kind -eq 'scan') { $res.Scans++ }
                if ($e.kind -eq 'delete') {
                    $res.Deletes++
                    if ($e.bytes) { $res.Freed += [long]$e.bytes }
                }
            }
        }
    } catch {}
    return $res
}

function Update-LifetimeStats {
    try {
        $s = Get-NexorLifetimeStats
        if ($s.Scans -eq 0 -and $s.Freed -le 0) {
            $TxtLifetime.Text = 'Истории пока нет — начните с проверки.'
        } elseif ($s.Freed -le 0) {
            $TxtLifetime.Text = 'Проверок: ' + $s.Scans + ' · удалений: ' + $s.Deletes
        } else {
            $TxtLifetime.Text = 'Освобождено: ' + (Format-Size $s.Freed) + ' · проверок: ' + $s.Scans
        }
    } catch {}
}

function Show-NexorOnboarding {
    param([switch]$Preview)
    $xaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="NEXOR" Width="560" SizeToContent="Height" WindowStartupLocation="CenterScreen"
        WindowStyle="None" AllowsTransparency="True" Background="Transparent" ResizeMode="NoResize">
  <Border CornerRadius="16" Background="#15181E" BorderBrush="#2A303A" BorderThickness="1" Padding="26">
    <StackPanel>
      <TextBlock Text="Добро пожаловать в NEXOR" FontSize="22" FontWeight="Bold" Foreground="#E8EAED"/>
      <TextBlock Text="Три шага — и компьютер станет чище." FontSize="13" Foreground="#9AA0AA" Margin="0,4,0,16"/>

      <StackPanel Orientation="Horizontal" Margin="0,0,0,12">
        <Border Width="26" Height="26" CornerRadius="13" Background="#2A303A"><TextBlock Text="1" Foreground="#E8EAED" FontWeight="Bold" HorizontalAlignment="Center" VerticalAlignment="Center"/></Border>
        <TextBlock Text="Проверьте, какие диски включены (кнопка «Настройки»)." Foreground="#D8DCE3" FontSize="12.5" Margin="10,4,0,0"/>
      </StackPanel>
      <StackPanel Orientation="Horizontal" Margin="0,0,0,12">
        <Border Width="26" Height="26" CornerRadius="13" Background="#2A303A"><TextBlock Text="2" Foreground="#E8EAED" FontWeight="Bold" HorizontalAlignment="Center" VerticalAlignment="Center"/></Border>
        <TextBlock Text="Нажмите «Начать проверку» и подождите — NEXOR всё найдёт сам." Foreground="#D8DCE3" FontSize="12.5" Margin="10,4,0,0"/>
      </StackPanel>
      <StackPanel Orientation="Horizontal" Margin="0,0,0,16">
        <Border Width="26" Height="26" CornerRadius="13" Background="#2A303A"><TextBlock Text="3" Foreground="#E8EAED" FontWeight="Bold" HorizontalAlignment="Center" VerticalAlignment="Center"/></Border>
        <TextBlock Text="Отметьте безопасное и нажмите «Удалить» — файлы уйдут в Корзину, их можно вернуть." Foreground="#D8DCE3" FontSize="12.5" Margin="10,4,0,0" TextWrapping="Wrap" MaxWidth="420"/>
      </StackPanel>

      <CheckBox x:Name="ChkOnbAgain" Content="Показывать при следующем запуске" Foreground="#9AA0AA" FontSize="11.5" Margin="0,0,0,14"/>

      <StackPanel Orientation="Horizontal" HorizontalAlignment="Right">
        <Button x:Name="BtnOnbLater" Content="Позже" MinWidth="90" Height="34" Margin="0,0,8,0"/>
        <Button x:Name="BtnOnbSettings" Content="Настроить диски" MinWidth="130" Height="34" Margin="0,0,8,0"/>
        <Button x:Name="BtnOnbScan" Content="Проверить компьютер" MinWidth="160" Height="34" Background="#3B82F6" Foreground="White" BorderThickness="0"/>
      </StackPanel>
    </StackPanel>
  </Border>
</Window>
'@
    try {
        $w = [System.Windows.Markup.XamlReader]::Parse($xaml)
        $script:onbAction = ''
        $w.FindName('BtnOnbScan').Add_Click({ $script:onbAction = 'scan'; $w.Close() })
        $w.FindName('BtnOnbSettings').Add_Click({ $script:onbAction = 'settings'; $w.Close() })
        $w.FindName('BtnOnbLater').Add_Click({ $script:onbAction = 'later'; $w.Close() })
        if ($Preview) {
            $t = New-Object Windows.Threading.DispatcherTimer
            $t.Interval = [TimeSpan]::FromMilliseconds(700)
            $t.Add_Tick({ $t.Stop(); $w.Close() })
            $t.Start()
        }
        $w.ShowDialog() | Out-Null
        if (-not $w.FindName('ChkOnbAgain').IsChecked) {
            try { Set-Content -LiteralPath (Get-NexorOnboardedPath) -Value '1' -Encoding ASCII } catch {}
        }
        if ($script:onbAction -eq 'scan') { Start-Scan 'All' }
        elseif ($script:onbAction -eq 'settings') { Show-SettingsDialog }
    } catch {}
}

function Show-DrivePicker {
    $x = @"
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="NEXOR · карта диска" Width="380" SizeToContent="Height" WindowStartupLocation="CenterOwner"
        Background="#0B0D10" ResizeMode="NoResize" FontFamily="Segoe UI">
  <StackPanel Margin="20">
    <TextBlock Text="Карта диска" FontSize="16" FontWeight="Bold" Foreground="#E8EAED"/>
    <TextBlock Text="Покажу, что занимает место: папки и файлы, размеры. Откроется в браузере." FontSize="11" Foreground="#8A8F98" TextWrapping="Wrap" Margin="0,4,0,12"/>
    <ComboBox x:Name="CmbDrv" FontSize="12"/>
    <StackPanel Orientation="Horizontal" HorizontalAlignment="Right" Margin="0,14,0,0">
      <Button x:Name="BtnNo" Content="Отмена" Padding="14,6" Margin="0,0,8,0"/>
      <Button x:Name="BtnGo" Content="Построить" Padding="14,6"/>
    </StackPanel>
  </StackPanel>
</Window>
"@
    $w = [System.Windows.Markup.XamlReader]::Parse($x)
    $cb = $w.FindName('CmbDrv')
    foreach ($d in ([System.IO.DriveInfo]::GetDrives() | Where-Object { $_.DriveType -eq [System.IO.DriveType]::Fixed -and $_.IsReady })) {
        $item = New-Object System.Windows.Controls.ComboBoxItem
        $free = [math]::Round($d.AvailableFreeSpace / 1GB, 1)
        $total = [math]::Round($d.TotalSize / 1GB, 1)
        $item.Content = ($d.Name + '  ·  свободно ' + $free + ' из ' + $total + ' ГБ')
        $item.Tag = $d.Name
        [void]$cb.Items.Add($item)
    }
    if ($cb.Items.Count -gt 0) { $cb.SelectedIndex = 0 }
    $script:mapPick = ''
    $w.FindName('BtnNo').Add_Click({ $w.Close() })
    $w.FindName('BtnGo').Add_Click({
        $sel = $w.FindName('CmbDrv').SelectedItem
        if ($sel) { $script:mapPick = [string]$sel.Tag }
        $w.Close()
    })
    $w.ShowDialog() | Out-Null
    return $script:mapPick
}

function Build-NexorMapHtml {
    param($JsonPath, $OutPath, $Root)
    $tree = Get-Content -LiteralPath $JsonPath -Raw -Encoding UTF8 | ConvertFrom-Json
    [long]$total = [long]$tree.s
    $rects = New-Object System.Collections.ArrayList
    $script:mapRects = $rects
    $colors = @('#2f6fb0', '#3f8f5f', '#b07a2f', '#8b5cf6', '#6b7280')
    function Add-NodeRect($node, [double]$x, [double]$y, [double]$w, [double]$h, [int]$depth) {
        if (-not $node -or $w -lt 0.5 -or $h -lt 0.5) { return }
        if ($depth -gt 0) {
            $idx = [Math]::Min($depth - 1, 4)
            $col = if ([string]$node.t -eq 'f') { '#556070' } else { $colors[$idx] }
            [void]$script:mapRects.Add([pscustomobject]@{ x = $x; y = $y; w = $w; h = $h; d = $depth; n = [string]$node.n; s = [long]$node.s; c = $col })
        }
        if ($depth -ge 4) { return }
        $kids = @($node.c | Where-Object { $_ -and [long]$_.s -gt 0 } | Sort-Object { [long]$_.s } -Descending)
        if ($kids.Count -eq 0) { return }
        [long]$ks = 0
        foreach ($k in $kids) { $ks += [long]$k.s }
        if ($ks -le 0) { return }
        $horiz = ($depth % 2 -eq 0)
        $pos = if ($horiz) { $x } else { $y }
        foreach ($k in $kids) {
            $frac = [double]([long]$k.s) / [double]$ks
            if ($horiz) {
                $kw = $w * $frac
                Add-NodeRect $k $pos $y $kw $h ($depth + 1)
                $pos += $kw
            } else {
                $kh = $h * $frac
                Add-NodeRect $k $x $pos $w $kh ($depth + 1)
                $pos += $kh
            }
        }
    }
    Add-NodeRect $tree 0 0 1200 700 0

    $sv = New-Object System.Text.StringBuilder
    [void]$sv.Append('<svg viewBox="0 0 1200 700" xmlns="http://www.w3.org/2000/svg">')
    foreach ($r in ($rects | Sort-Object d)) {
        $nm = [System.Security.SecurityElement]::Escape($r.n)
        $sz = Format-Size $r.s
        [void]$sv.Append('<rect x="' + [math]::Round($r.x, 1) + '" y="' + [math]::Round($r.y, 1) + '" width="' + [math]::Round($r.w, 1) + '" height="' + [math]::Round($r.h, 1) + '" fill="' + $r.c + '" opacity="0.92"><title>' + $nm + ' — ' + $sz + '</title></rect>')
        if ($r.d -le 3 -and $r.w -gt 62 -and $r.h -gt 17) {
            $label = if ($r.n.Length -gt 24) { $r.n.Substring(0, 22) + '…' } else { $r.n }
            [void]$sv.Append('<text x="' + [math]::Round($r.x + 4, 1) + '" y="' + [math]::Round($r.y + 13, 1) + '" fill="#ffffff" font-size="10" font-family="Segoe UI, Arial">' + [System.Security.SecurityElement]::Escape($label) + '</text>')
            if ($r.h -gt 32) {
                [void]$sv.Append('<text x="' + [math]::Round($r.x + 4, 1) + '" y="' + [math]::Round($r.y + 26, 1) + '" fill="#d8dce3" font-size="9" font-family="Segoe UI, Arial">' + $sz + '</text>')
            }
        }
    }
    [void]$sv.Append('</svg>')

    $html = @"
<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>NEXOR · карта ROOT</title>
<style>
body{background:#0b0d10;color:#e8eaed;font-family:Segoe UI,Arial;margin:0;padding:20px}
h1{font-size:18px;margin:0 0 4px}
.sub{color:#8a8f98;font-size:12px;margin-bottom:14px}
svg{width:100%;height:auto;background:#12151a;border-radius:12px;display:block}
rect{stroke:#0b0d10;stroke-width:1}
.legend{color:#8a8f98;font-size:11px;margin-top:12px}
b{color:#e8eaed}
</style></head><body>
<h1>Карта диска ROOT</h1>
<div class="sub">Всего <b>TOTALSIZE</b>. Наведите на прямоугольник — покажет имя и размер. Вложенность: папки → папки → файлы.</div>
SVG
<div class="legend">Прямоугольники: синий — папки верхнего уровня, зелёный — вложенные, оранжевый — ещё глубже, серый — файлы. Площадь пропорциональна размеру.</div>
</body></html>
"@
    $html = $html.Replace('ROOT', $Root).Replace('TOTALSIZE', (Format-Size $total)).Replace('SVG', $sv.ToString())
    [System.IO.File]::WriteAllText($OutPath, $html, (New-Object System.Text.UTF8Encoding($false)))
}

function Start-NexorDiskMap {
    param([string]$Root)
    try {
        $tmp = Join-Path $env:TEMP ('nexor-map-' + [guid]::NewGuid().ToString('N') + '.json')
        $Global:MapJson = $tmp
        $Global:MapRoot = $Root
        $Global:MapJob = Start-Job -FilePath (Join-Path $appDir 'lib\DiskMap.ps1') -ArgumentList $Root, $tmp
        $TxtStatus.Text = 'Строю карту ' + $Root + ' — до минуты…'
        $Global:MapTimer = New-Object Windows.Threading.DispatcherTimer
        $Global:MapTimer.Interval = [TimeSpan]::FromSeconds(1)
        $Global:MapTimer.Add_Tick({
            try {
                if ($Global:MapJob.State -eq 'Completed') {
                    $Global:MapTimer.Stop()
                    $out = Join-Path $env:TEMP 'nexor-diskmap.html'
                    Build-NexorMapHtml -JsonPath $Global:MapJson -OutPath $out -Root $Global:MapRoot
                    Start-Process $out
                    $TxtStatus.Text = 'Карта диска открыта в браузере'
                    Remove-Job $Global:MapJob -Force
                } elseif ($Global:MapJob.State -eq 'Failed') {
                    $Global:MapTimer.Stop()
                    $TxtStatus.Text = 'Не удалось построить карту диска'
                    Remove-Job $Global:MapJob -Force
                }
            } catch { $Global:MapTimer.Stop(); $TxtStatus.Text = 'Ошибка карты: ' + $_.Exception.Message }
        })
        $Global:MapTimer.Start()
    } catch { $TxtStatus.Text = 'Ошибка карты: ' + $_.Exception.Message }
}

function Show-HistoryDialog {
    $path = Get-NexorHistoryPath
    $lines = @()
    if (Test-Path -LiteralPath $path) {
        try {
            $parsed = Get-Content -LiteralPath $path -Raw -Encoding UTF8 | ConvertFrom-Json
            $items = @()
            foreach ($x in $parsed) { if ($x -and $x.kind) { $items += $x } }
            foreach ($e in ($items | Select-Object -Last 60)) {
                $when = ''
                try { $when = ([datetime]$e.time).ToString('dd.MM HH:mm') } catch { $when = [string]$e.time }
                if ($e.kind -eq 'delete') {
                    $lines += ('{0}  удаление: объектов {1}, занятых {2}, ошибок {3}' -f $when, $e.ok, $e.busy, $e.fail)
                } else {
                    $lines += ('{0}  проверка «{1}»: находок {2}' -f $when, $e.section, $e.findings)
                }
            }
        } catch {}
    }
    if ($lines.Count -eq 0) { $lines = @('Пока пусто — история появится после первой проверки.') }
    $x = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="NEXOR · история" Width="560" Height="420" WindowStartupLocation="CenterOwner"
        Background="#0B0D10" ResizeMode="CanResize" FontFamily="Segoe UI">
  <DockPanel Margin="16">
    <Button x:Name="BtnClose" DockPanel.Dock="Bottom" Content="Закрыть" Padding="16,7" HorizontalAlignment="Right" Margin="0,10,0,0"/>
    <TextBox x:Name="TxtHistory" IsReadOnly="True" AcceptsReturn="True" TextWrapping="NoWrap"
             Background="#101317" Foreground="#C6CBD3" BorderThickness="0" FontFamily="Consolas" FontSize="11.5"
             VerticalScrollBarVisibility="Auto" HorizontalScrollBarVisibility="Auto"/>
  </DockPanel>
</Window>
'@
    $dw = [Windows.Markup.XamlReader]::Load((New-Object System.Xml.XmlNodeReader ([xml]$x)))
    $dw.FindName('TxtHistory').Text = ($lines -join "`r`n")
    $dw.FindName('BtnClose').Add_Click({ $dw.Close() })
    [void]$dw.ShowDialog()
}

# ---- проверка обновлений ----
function Get-NexorRemoteText {
    param([string]$Url)
    if ($Url -match '(?i)^https?://') {
        try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 } catch {}
        $r = Invoke-WebRequest -Uri $Url -UseBasicParsing -TimeoutSec 15 -MaximumRedirection 5
        $c = $r.Content
        # PowerShell 5.1 может вернуть содержимое байтами — декодируем как UTF-8.
        if ($c -is [byte[]]) { return [Text.Encoding]::UTF8.GetString($c) }
        return [string]$c
    }
    if (Test-Path -LiteralPath $Url) { return [string](Get-Content -LiteralPath $Url -Raw -Encoding UTF8) }
    throw 'источник не найден'
}
function Find-NexorUpdate {
    $cfg = Get-NexorConfig -BaseDir $appDir
    $base = ([string]$cfg.UpdateUrl).Trim()
    if (-not $base) { return '' }
    $base = $base.TrimEnd('/')
    $stamp = '?_=' + [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    $verUrl = if ($base -match '(?i)\.txt$') { $base } else { $base + '/version.txt' }
    if ($verUrl -match '(?i)^https?://') { $verUrl = $verUrl + $stamp }
    try {
        $remote = (Get-NexorRemoteText $verUrl).Trim()
        $remoteV = [version]$remote
        $localV = [version]$Global:NexorVersion
        if ($remoteV -gt $localV) { return [string]$remoteV }
    } catch {}
    return ''
}
function Check-NexorUpdates {
    param([bool]$silent = $false)
    $cfg = Get-NexorConfig -BaseDir $appDir
    if (-not ([string]$cfg.UpdateUrl).Trim()) {
        if (-not $silent) { [System.Windows.MessageBox]::Show('Адрес обновлений не задан. Откройте «Настройки» и укажите папку или ссылку, где лежат version.txt и NEXOR-Setup.exe.', 'NEXOR · обновления', 'OK', 'Information') | Out-Null }
        return
    }
    $remote = Find-NexorUpdate
    if (-not $remote) {
        if (-not $silent) { [System.Windows.MessageBox]::Show(('У вас последняя версия: ' + $Global:NexorVersion + '.'), 'NEXOR · обновления', 'OK', 'Information') | Out-Null }
        return
    }
    $q = "Доступна версия $remote (у вас $($Global:NexorVersion)).`n`nСкачать и установить сейчас? NEXOR закроется и запустит установщик."
    if ([System.Windows.MessageBox]::Show($q, 'NEXOR · обновления', [System.Windows.MessageBoxButton]::YesNo, [System.Windows.MessageBoxImage]::Question) -ne [System.Windows.MessageBoxResult]::Yes) { return }
    $base = ([string]$cfg.UpdateUrl).Trim().TrimEnd('/')
    if ($base -match '(?i)\.txt$') { $base = Split-Path $base -Parent }
    $setupUrl = $base + '/NEXOR-Setup.exe'
    # Тот же приём против кэша CDN: иначе можно скачать старый установщик.
    if ($setupUrl -match '(?i)^https?://') { $setupUrl = $setupUrl + '?_=' + [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() }
    $tmp = Join-Path $env:TEMP ('NEXOR-Setup-' + $remote + '.exe')
    try {
        if ($setupUrl -match '(?i)^https?://') {
            try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 } catch {}
            Invoke-WebRequest -Uri $setupUrl -OutFile $tmp -UseBasicParsing -TimeoutSec 180 -MaximumRedirection 5
        } else {
            Copy-Item -LiteralPath $setupUrl -Destination $tmp -Force
        }
    } catch {
        [System.Windows.MessageBox]::Show("Не удалось скачать установщик: $($_.Exception.Message)", 'NEXOR · обновления', 'OK', 'Warning') | Out-Null
        return
    }
    try {
        # Скачанный файл получает метку «из интернета» — снимаем, иначе
        # установщик упрётся в SmartScreen.
        try { Unblock-File -LiteralPath $tmp -ErrorAction SilentlyContinue } catch {}
        Start-Process -FilePath $tmp -ArgumentList '/SILENT', '/SUPPRESSMSGBOXES', '/NORESTART'
        Start-Sleep -Milliseconds 500
        $win.Close()
    } catch {
        [System.Windows.MessageBox]::Show("Не удалось запустить установщик: $($_.Exception.Message)", 'NEXOR · обновления', 'OK', 'Warning') | Out-Null
    }
}

# ---- настройки ----
function Set-NexorScheduleTask {
    param([bool]$Enabled)
    $tn = 'NEXOR weekly scan'
    try {
        if ($Enabled) {
            $exe = Join-Path $appDir 'NEXOR.exe'
            if (-not (Test-Path -LiteralPath $exe)) { return }
            $tr = '"' + $exe + '" --auto --exit'
            & schtasks.exe /Create /F /SC WEEKLY /D SUN /ST 10:00 /TN $tn /TR $tr /RL LIMITED 2>&1 | Out-Null
            Log-Nexor ('расписание включено: ' + $tr)
        } else {
            & schtasks.exe /Delete /F /TN $tn 2>&1 | Out-Null
            Log-Nexor 'расписание выключено'
        }
    } catch {}
}

function Show-SettingsDialog {
    $cfg = Get-NexorConfig -BaseDir $appDir
    $x = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="NEXOR · настройки" Width="480" SizeToContent="Height" WindowStartupLocation="CenterOwner"
        Background="#0B0D10" ResizeMode="NoResize" FontFamily="Segoe UI">
  <StackPanel Margin="20">
    <TextBlock Text="Настройки NEXOR" FontSize="16" FontWeight="Bold" Foreground="#E8EAED"/>
    <TextBlock x:Name="TxtVer" Text="" FontSize="10.5" Foreground="#707682" Margin="0,2,0,14" TextWrapping="Wrap"/>
    <CheckBox x:Name="ChkAdmin" Content="Запускать с правами администратора" Foreground="#E8EAED" FontSize="12"/>
    <CheckBox x:Name="ChkWidget" Content="Мониторинг в трее при входе в систему" Foreground="#E8EAED" FontSize="12" Margin="0,8,0,0"/>
    <TextBlock Text="Какие диски проверять" FontSize="11" Foreground="#8A8F98" Margin="0,16,0,6"/>
    <WrapPanel x:Name="DrivesPanel"/>
    <TextBlock Text="Ничего не отмечено = все фиксированные диски" FontSize="10" Foreground="#565B63" Margin="0,6,0,0"/>
    <TextBlock Text="Папка обновлений (version.txt и NEXOR-Setup.exe)" FontSize="11" Foreground="#8A8F98" Margin="0,16,0,6"/>
    <TextBox x:Name="TxtUpdate" Background="#14161A" Foreground="#E8EAED" BorderBrush="#1F2228"
             BorderThickness="1" Padding="8,5" FontSize="11.5"/>
    <TextBlock Text="Исключения: папки, которые не трогать (по одной в строке)" FontSize="11" Foreground="#8A8F98" Margin="0,14,0,6"/>
    <TextBox x:Name="TxtExclude" Height="58" AcceptsReturn="True" VerticalScrollBarVisibility="Auto" Background="#14161A" Foreground="#E8EAED" BorderBrush="#1F2228" BorderThickness="1" Padding="8,5" FontSize="11.5"/>
    <CheckBox x:Name="ChkSchedule" Content="Проверять автоматически раз в неделю (вс, 10:00)" Foreground="#E8EAED" FontSize="12" Margin="0,12,0,0"/>
    <StackPanel Orientation="Horizontal" Margin="0,18,0,0">
      <Button x:Name="BtnSave" Content="Сохранить" Padding="16,7"/>
      <Button x:Name="BtnCancel" Content="Отмена" Padding="16,7" Margin="8,0,0,0"/>
      <Button x:Name="BtnHist" Content="История" Padding="16,7" Margin="8,0,0,0"/>
      <Button x:Name="BtnUpd" Content="Проверить обновления" Padding="16,7" Margin="8,0,0,0"/>
    </StackPanel>
  </StackPanel>
</Window>
'@
    $dw = [Windows.Markup.XamlReader]::Load((New-Object System.Xml.XmlNodeReader ([xml]$x)))
    $dw.FindName('TxtVer').Text = ('Версия ' + $Global:NexorVersion + ' · ' + $appDir)
    $dw.FindName('ChkAdmin').IsChecked = [bool]$cfg.Admin
    $dw.FindName('ChkWidget').IsChecked = [bool]$cfg.Widget
    $dw.FindName('TxtUpdate').Text = [string]$cfg.UpdateUrl
    $dw.FindName('TxtExclude').Text = (@($cfg.Exclude) -join [Environment]::NewLine)
    $dw.FindName('ChkSchedule').IsChecked = [bool]$cfg.Schedule

    $panel = $dw.FindName('DrivesPanel')
    $allowed = @($cfg.Drives)
    foreach ($d in ([System.IO.DriveInfo]::GetDrives() | Where-Object { $_.DriveType -eq [System.IO.DriveType]::Fixed -and $_.IsReady })) {
        $letter = $d.Name.Substring(0, 1).ToUpper()
        $cb = New-Object System.Windows.Controls.CheckBox
        $cb.Content = $letter + ':'
        $cb.Tag = $letter
        $cb.Foreground = Brush '#E8EAED'
        $cb.Margin = New-Object System.Windows.Thickness -ArgumentList 0, 0, 14, 4
        $cb.IsChecked = ($allowed.Count -eq 0 -or ($allowed -contains $letter))
        [void]$panel.Children.Add($cb)
    }

    $dw.FindName('BtnCancel').Add_Click({ $dw.Close() })
    $dw.FindName('BtnCancel').IsCancel = $true
    $dw.FindName('BtnHist').Add_Click({ Show-HistoryDialog })
    $dw.FindName('BtnUpd').Add_Click({ Check-NexorUpdates $false })
    $dw.FindName('BtnSave').Add_Click({
        $letters = @()
        foreach ($c in @($panel.Children)) {
            if ($c -is [System.Windows.Controls.CheckBox] -and $c.IsChecked) { $letters += [string]$c.Tag }
        }
        $exLines = @(([string]$dw.FindName('TxtExclude').Text) -split "?
" | ForEach-Object { $_.Trim().TrimEnd('\') } | Where-Object { $_.Length -gt 3 })
        $doSched = [bool]$dw.FindName('ChkSchedule').IsChecked
        $saved = Save-NexorConfig -BaseDir $appDir -Drives $letters -Admin ([bool]$dw.FindName('ChkAdmin').IsChecked) `
            -Widget ([bool]$dw.FindName('ChkWidget').IsChecked) -UpdateUrl ([string]$dw.FindName('TxtUpdate').Text) `
            -Exclude $exLines -Schedule $doSched
        Set-NexorScheduleTask $doSched
        $Global:NexorExclude = $exLines
        if ($saved) {
            [System.Windows.MessageBox]::Show("Сохранено.`n`nДиски применятся при следующей проверке. Права администратора и значок в трее — после перезапуска NEXOR.", 'NEXOR · настройки', 'OK', 'Information') | Out-Null
            $dw.Close()
        } else {
            [System.Windows.MessageBox]::Show('Не удалось записать nexor.cfg рядом с программой (нет прав?).', 'NEXOR · настройки', 'OK', 'Warning') | Out-Null
        }
    })
    $Global:SettingsWindow = $dw
    [void]$dw.ShowDialog()
}
$BtnSettings.Add_Click({ Show-SettingsDialog })
$BtnMap.Add_Click({ $r = Show-DrivePicker; if ($r) { Start-NexorDiskMap $r } })
# ---- выделить всё безопасное ----
function Select-AllSafe {
    $Global:SuppressCheckEvent = $true
    foreach ($r in $Global:RowsForUi) {
        if ($r.CanDelete -and $r.AutoCheck) { $r.IsChecked = $true }
    }
    $Global:SuppressCheckEvent = $false
    Update-SelectionStats
}

# ---- клавиши ----
$win.Add_KeyDown({
    param($sender, $e)
    try {
        $key = $e.Key
        $ctrl = (([System.Windows.Input.Keyboard]::Modifiers -band [System.Windows.Input.ModifierKeys]::Control) -ne 0)
        if ($key -eq [System.Windows.Input.Key]::F5) {
            if (-not $Global:ScanState) {
                $s = $Global:Sections[[string]$Global:Section]
                if ($s) { Start-Scan ($s.Modes -join ',') $s.Cats }
            }
            $e.Handled = $true
        } elseif ($key -eq [System.Windows.Input.Key]::F1) {
            Show-SettingsDialog
            $e.Handled = $true
        } elseif ($key -eq [System.Windows.Input.Key]::Escape) {
            if ($Global:SearchText) { $TxtSearch.Text = '' }
            $e.Handled = $true
        } elseif ($key -eq [System.Windows.Input.Key]::Delete) {
            if ($BtnDelete.IsEnabled) {
                $BtnDelete.RaiseEvent((New-Object System.Windows.RoutedEventArgs([System.Windows.Controls.Primitives.ButtonBase]::ClickEvent)))
                $e.Handled = $true
            }
        } elseif ($ctrl -and $key -eq [System.Windows.Input.Key]::F) {
            [void]$TxtSearch.Focus()
            $e.Handled = $true
        } elseif ($ctrl -and $key -eq [System.Windows.Input.Key]::A -and $ListFindings.IsKeyboardFocusWithin) {
            Select-AllSafe
            $e.Handled = $true
        }
    } catch {}
})

# ---- контекстное меню списка ----
$cm = New-Object System.Windows.Controls.ContextMenu
$miOpen = New-Object System.Windows.Controls.MenuItem
$miOpen.Header = 'Открыть папку'
$miOpen.Add_Click({
    if ($ListFindings.SelectedItem) {
        $BtnOpen.RaiseEvent((New-Object System.Windows.RoutedEventArgs([System.Windows.Controls.Primitives.ButtonBase]::ClickEvent)))
    }
})
$miCopyPath = New-Object System.Windows.Controls.MenuItem
$miCopyPath.Header = 'Скопировать путь'
$miCopyPath.Add_Click({
    if ($ListFindings.SelectedItem) {
        $first = (([string]$ListFindings.SelectedItem.Path) -split "`n")[0].Trim()
        if ($first) { try { [System.Windows.Clipboard]::SetText($first) } catch {} }
    }
})
$miCopyName = New-Object System.Windows.Controls.MenuItem
$miCopyName.Header = 'Скопировать название'
$miCopyName.Add_Click({
    if ($ListFindings.SelectedItem) { try { [System.Windows.Clipboard]::SetText([string]$ListFindings.SelectedItem.Title) } catch {} }
})
[void]$cm.Items.Add($miOpen)
[void]$cm.Items.Add($miCopyPath)
[void]$cm.Items.Add($miCopyName)
$ListFindings.ContextMenu = $cm
$ListFindings.Add_PreviewMouseRightButtonDown({
    param($sender, $e)
    try {
        $dep = $sender.InputHitTest($e.GetPosition($sender))
        while ($dep -and -not ($dep -is [System.Windows.Controls.ListBoxItem])) {
            $dep = [System.Windows.Media.VisualTreeHelper]::GetParent($dep)
        }
        if ($dep) { $dep.IsSelected = $true }
    } catch {}
})

# ---- select all (safe only) ----
$ChkAll.Add_Click({
    if ($Global:SuppressCheckEvent) { return }
    $want = [bool]$ChkAll.IsChecked
    $Global:SuppressCheckEvent = $true
    # Отмечаем только те строки, что реально видны с текущим фильтром:
    # иначе можно случайно удалить то, чего не видишь на экране.
    foreach ($r in $Global:RowsForUi) {
        if ($r.CanDelete -and $r.AutoCheck) { $r.IsChecked = $want }
    }
    $Global:SuppressCheckEvent = $false
    Update-SelectionStats
})

# ---- scan ----
$Global:ScanState = $null

function Update-RunSectionButton {
    $scanning = ($Global:ScanState -and -not $Global:ScanState.Sync.Done)
    if ($scanning) {
        $BtnRunSection.Content = 'ОСТАНОВИТЬ'
        $BtnRunSection.IsEnabled = $true
    } else {
        $BtnRunSection.Content = if ([string]$Global:Section -eq 'All') { 'НАЧАТЬ ПРОВЕРКУ' } else { 'ПРОВЕРИТЬ РАЗДЕЛ' }
        $BtnRunSection.IsEnabled = $true
    }
}

function Start-Scan {
    param([string]$mode, $cats = $null)
    if ($Global:ScanState -and -not $Global:ScanState.Sync.Done) { return }
    $Global:SectionReady = $false
    $BtnRunSection.IsEnabled = $false
    Set-SectionHint

    # Старые находки не стираем: при проверке одного раздела остальные вкладки
    # должны сохранить свои результаты. Замена — в обработчике завершения.
    $Global:RowsForUi.Clear()
    $Global:FilterSev = 'All'
    $ListHeader.Text = 'НАХОДКИ · 0'
    $StatSafe.Text = '—'; $StatCaution.Text = '—'; $StatNever.Text = '—'
    $StatSafeSize.Text = ''; $StatCautionSize.Text = ''
    $StatSelected.Text = '0'; $StatSelectedSize.Text = 'ничего не выбрано'
    $BtnDelete.IsEnabled = $false
    $BtnOpen.IsEnabled = $false
    $DetailEmpty.Visibility = 'Visible'
    $DetailBody.Visibility = 'Collapsed'
    $ChkAll.IsChecked = $false
    $TxtPhase.Text = 'Подготовка…'
    $ProgressFill.Width = 0

    $sync = [hashtable]::Synchronized(@{ Percent = 0; Phase = 'Старт'; Done = $false; Error = $null; Cancel = $false })
    $results = New-Object System.Collections.ArrayList
    $rs = [runspacefactory]::CreateRunspace()
    $rs.Open()
    $ps = [powershell]::Create()
    $ps.Runspace = $rs
    Log-Nexor ('скан запущен: режим ' + $mode)
    [void]$ps.AddScript({
        param($lib, $sync, $mode, $results)
        try {
            . $lib
            [void](Invoke-NexorScan -Mode $mode -Progress $sync -Results $results)
        } catch {
            $sync.Error = $_.Exception.Message
            try {
                [System.IO.File]::AppendAllText((Join-Path $env:LOCALAPPDATA 'NEXOR\nexor.log'),
                    (Get-Date -Format 'yyyy-MM-dd HH:mm:ss') + '  СБОЙ СКАНА: ' + $_.Exception.GetType().FullName + ': ' + $_.Exception.Message + "`r`n" + $_.InvocationInfo.PositionMessage + "`r`n")
            } catch {}
        } finally {
            $sync.Done = $true
        }
    }).AddArgument($libPath).AddArgument($sync).AddArgument($mode).AddArgument($results)

    $handle = $ps.BeginInvoke()
    $Global:ScanState = @{ PS = $ps; Handle = $handle; Sync = $sync; Results = $results; RS = $rs; Mode = [string]$mode; Cats = @($cats) }
    $Global:ScanStart = Get-Date
    $TxtStatus.Text = 'Идёт сканирование…'
    $timer.Start()
    Update-RunSectionButton
}

$timer = New-Object Windows.Threading.DispatcherTimer
$timer.Interval = [TimeSpan]::FromMilliseconds(200)
$timer.Add_Tick({
    $st = $Global:ScanState
    if (-not $st) { $timer.Stop(); return }
    $sync = $st.Sync
    $TxtPhase.Text = [string]$sync.Phase
    $pct = [double]$sync.Percent
    if ($pct -lt 0) { $pct = 0 }
    if ($pct -gt 100) { $pct = 100 }
    $railW = $ProgressRail.ActualWidth
    if ($railW -le 0) { $railW = 600 }
    $ProgressFill.Width = [math]::Round($railW * $pct / 100.0)
    # Прогноз оставшегося времени по текущему темпу.
    if ($Global:ScanStart -and $pct -ge 5 -and $pct -lt 100) {
        try {
            $elapsed = ((Get-Date) - $Global:ScanStart).TotalSeconds
            $total = $elapsed * 100.0 / $pct
            $left = [int][math]::Round($total - $elapsed)
            if ($left -gt 1) { $TxtStatus.Text = 'Идёт сканирование… осталось ~' + $left + ' с' }
            else { $TxtStatus.Text = 'Идёт сканирование… почти готово' }
        } catch {}
    }

    if ($sync.Done) {
        $timer.Stop()
        try { [void]$st.PS.EndInvoke($st.Handle) } catch {}
        try { $st.PS.Dispose(); $st.RS.Dispose() } catch {}

        if ($sync.Error) {
            Log-Nexor ('скан ПРОВАЛИЛСЯ: ' + $sync.Error)
            $TxtPhase.Text = 'Ошибка: ' + $sync.Error
            $TxtStatus.Text = 'Сканирование прервано'
            $Global:ScanState = $null
            Update-RunSectionButton
            Set-SectionHint
            return
        }

        # Полная проверка заменяет всё; проверка одного раздела обновляет только
        # его строки, остальные разделы сохраняют прошлые находки.
        $scanMode = [string]$st.Mode
        $scanCats = @($st.Cats)
        $newCats = @($st.Results | ForEach-Object { [string]$_.Category } | Sort-Object -Unique)
        if ($scanMode -eq 'All') {
            $Global:AllRows.Clear()
        } else {
            $replaceCats = @($scanCats + $newCats | Where-Object { $_ } | Sort-Object -Unique)
            foreach ($oldRow in @($Global:AllRows)) {
                if ($replaceCats -contains $oldRow.Category) { [void]$Global:AllRows.Remove($oldRow) }
            }
        }
        foreach ($r in $st.Results) {
            $m = $sevMeta[$r.Severity]
            if (-not $m) { $m = $sevMeta['Info'] }
            $sub = $r.Category
            if ($r.Path -and $r.Path.Trim().Length -gt 0) {
                $p1 = ($r.Path -split "`n")[0]
                if ($p1.Length -gt 95) { $p1 = $p1.Substring(0, 95) + '…' }
                $sub = $r.Category + ' · ' + $p1
            }
            $row = New-Object Nexor.Row
            $row.SevKey = [string]$r.Severity
            $row.SevLabel = $m.Label
            $row.Title = [string]$r.Title
            $row.Category = [string]$r.Category
            $row.Detail = [string]$r.Detail
            $row.How = [string]$r.How
            $row.Path = [string]$r.Path
            $row.SizeBytes = [long]$r.SizeBytes
            $row.SizeText = Format-Size ([long]$r.SizeBytes)
            $row.Sub = $sub
            $row.CanDelete = [bool]$r.CanDelete
            # Галочка доступна и для служб: их не удаляют, а включают/отключают.
            $isServiceRow = ($r.Meta -and ([string]$r.Meta.Kind -eq 'Service'))
            $row.Selectable = ([bool]$r.CanDelete -or $isServiceRow)
            $row.AutoCheck = if ($null -ne $r.AutoCheck) { [bool]$r.AutoCheck } else { $true }
            $row.Meta = $r.Meta
            if ($r.Category -eq 'Игры' -and $r.Meta -and $r.Meta.Dir) {
                $row.Icon = Get-NexorGameIcon ([string]$r.Meta.Dir)
            }
            $Global:AllRows.Add($row)
        }
        $Global:FilterCat = ''
        Update-CategoryFilter
        Apply-Filter 'All'
        Update-Stats
        Update-Chips
        $Global:ScanState = $null
        $Global:SectionReady = $true
        Add-NexorHistory ([pscustomobject]@{
            kind = 'scan'; time = (Get-Date).ToString('o')
            section = [string]$Global:Sections[[string]$Global:Section].Label
            mode = $scanMode; findings = $Global:AllRows.Count
        })
        Update-RunSectionButton
        Set-SectionHint
        Update-LifetimeStats
        try {
            if ($Global:NexorTray -and -not $sync['Cancel']) {
                $Global:NexorTray.ShowBalloonTip(6000, 'NEXOR', ('Проверка завершена. Найдено пунктов: ' + $Global:AllRows.Count), [System.Windows.Forms.ToolTipIcon]::Info)
            }
        } catch {}
        if ($Global:AutoScan -and $Global:AutoExit) {
            $Global:AutoClose = New-Object Windows.Threading.DispatcherTimer
            $Global:AutoClose.Interval = [TimeSpan]::FromSeconds(3)
            $Global:AutoClose.Add_Tick({ $Global:AutoClose.Stop(); $win.Close() })
            $Global:AutoClose.Start()
        }
        if ($sync['Cancel']) {
            $TxtPhase.Text = 'Сканирование остановлено'
            $TxtStatus.Text = 'Остановлено — показаны уже найденные пункты'
        } else {
            $TxtPhase.Text = 'Сканирование завершено'
            $TxtStatus.Text = 'Найдено пунктов: ' + $Global:AllRows.Count
        }
        $ProgressFill.Width = $ProgressRail.ActualWidth
        Log-Nexor ('скан завершён: режим ' + $scanMode + ', пунктов ' + $Global:AllRows.Count + $(if ($sync['Cancel']) { ' (остановлен)' } else { '' }))
    }
})

$checkHandler = [System.Windows.RoutedEventHandler]{
    param($sender, $e)
    Update-SelectionStats
    # Без этого кнопки «Отключить службу» / «Включить службу» остаются серыми:
    # раньше они обновлялись только при входе в раздел.
    try { Update-ServiceButtons } catch {}
}
$ListFindings.AddHandler([System.Windows.Controls.CheckBox]::CheckedEvent, $checkHandler)
$ListFindings.AddHandler([System.Windows.Controls.CheckBox]::UncheckedEvent, $checkHandler)

# ---- sections: вкладки (каждый раздел показывает только свои находки) ----
$Global:Sections = [ordered]@{
    'Junk'     = @{ Label = 'Мусор';      Hint = 'временные файлы, кэши, остатки обновлений, загрузки'; Modes = @('Junk', 'Downloads'); Cats = @('Ненужные файлы', 'Служебные файлы', 'Загрузки') }
    'Games'    = @{ Label = 'Игры';       Hint = 'установленные игры и следы удалённых'; Modes = @('Games'); Cats = @('Игры') }
    'Services' = @{ Label = 'Службы';     Hint = 'сторонние службы и автозагрузка'; Modes = @('Services', 'Startup'); Cats = @('Службы', 'Автозагрузка') }
    'Apps'     = @{ Label = 'Программы';  Hint = 'установленные программы, приложения Магазина и остатки'; Modes = @('Apps', 'Leftovers'); Cats = @('Программы', 'Остатки программ') }
    'Misc'     = @{ Label = 'Разное';     Hint = 'дубликаты, большие файлы, пустые папки, ярлыки, диски, стабильность'; Modes = @('Duplicates', 'BigFiles', 'EmptyDirs', 'Shortcuts', 'Disks', 'Stability'); Cats = @('Дубликаты', 'Большие файлы', 'Пустые папки', 'Ярлыки', 'Диски', 'Стабильность') }
}
$Global:Section = 'Junk'
$Global:SectionReady = $false

function Get-SectionRows {
    param([string]$name)
    $s = $Global:Sections[$name]
    if (-not $s) { return @() }
    return @($Global:AllRows | Where-Object { $s.Cats -contains $_.Category })
}

function Set-SectionHint {
    $name = [string]$Global:Section
    $s = $Global:Sections[$name]
    if (-not $s) { return }
    if ($Global:ScanState) { $TxtSectionHint.Text = '— идёт проверка, подождите…'; return }
    $n = @(Get-SectionRows $name).Count
    if ($n -gt 0) { $TxtSectionHint.Text = ('— находок: ' + $n + ' · ' + $s.Hint) }
    else { $TxtSectionHint.Text = ('— раздел ещё не проверялся · ' + $s.Hint) }
}

function Set-Section {
    param([string]$name)
    if (-not $Global:Sections.Contains($name)) { $name = 'Junk' }
    $Global:Section = $name
    $TxtSection.Text = $Global:Sections[$name].Label
    $tabs = @(@('BtnJunk', 'Junk'), @('BtnGames', 'Games'), @('BtnServices', 'Services'), @('BtnApps', 'Apps'), @('BtnMisc', 'Misc'))
    foreach ($pair in $tabs) {
        $b = G $pair[0]
        if ($b) {
            if ($name -eq $pair[1]) {
                $b.Background = Brush '#2A2F37'
                $b.Foreground = Brush '#E8EAED'
            } else {
                $b.Background = Brush '#1A1D22'
                $b.Foreground = Brush '#9AA1AC'
            }
        }
    }
    $isSvc = ($name -eq 'Services')
    $BtnDelete.Visibility = if ($isSvc) { 'Collapsed' } else { 'Visible' }
    $BtnOpen.Visibility = if ($isSvc) { 'Collapsed' } else { 'Visible' }
    $BtnService.Visibility = if ($isSvc) { 'Visible' } else { 'Collapsed' }
    $BtnServiceOn.Visibility = if ($isSvc) { 'Visible' } else { 'Collapsed' }
    if ($isSvc) { try { Update-ServiceButtons } catch {} }
    else { $BtnService.IsEnabled = $false; $BtnServiceOn.IsEnabled = $false }
    Update-RunSectionButton
    Update-CategoryFilter
    Apply-Filter $Global:FilterSev
    Update-Stats
    Set-SectionHint
}

$BtnJunk.Add_Click({ Set-Section 'Junk' })
$BtnGames.Add_Click({ Set-Section 'Games' })
$BtnServices.Add_Click({ Set-Section 'Services' })
$BtnApps.Add_Click({ Set-Section 'Apps' })
$BtnMisc.Add_Click({ Set-Section 'Misc' })

$BtnRunSection.Add_Click({
    # Если проверка идёт — эта же кнопка её останавливает.
    if ($Global:ScanState -and -not $Global:ScanState.Sync.Done) {
        try { $Global:ScanState.Sync['Cancel'] = $true } catch {}
        $BtnRunSection.Content = 'ОСТАНОВКА…'
        $BtnRunSection.IsEnabled = $false
        $TxtPhase.Text = 'Останавливаю… (текущий этап завершится)'
        return
    }
    $s = $Global:Sections[[string]$Global:Section]
    if (-not $s) { $s = $Global:Sections['Junk'] }
    Start-Scan ($s.Modes -join ',') $s.Cats
})
$BtnScanAll.Add_Click({ Start-Scan 'All' })
$BtnRecycle.Add_Click({ try { Start-Process 'shell:RecycleBinFolder' } catch {} })
Set-Section 'Junk'
# ---- open folder ----
$BtnOpen.Add_Click({
    $row = $ListFindings.SelectedItem
    if (-not $row) { return }
    $p = ($row.Path -split "`n")[0]
    if ($p -and $p.Trim().Length -gt 0 -and $p -notmatch '→' -and (Test-Path -LiteralPath $p -PathType Container)) {
        Start-Process explorer.exe $p
        return
    }
    if ($p -and $p.Trim().Length -gt 0 -and $p -notmatch '→' -and (Test-Path -LiteralPath $p)) {
        Start-Process explorer.exe ('/select,"' + $p + '"')
        return
    }
    # у программы нет папки в реестре — открываем разумное место или объясняем
    if ($row.Meta) {
        if ($row.Meta.Kind -eq 'Appx') {
            [System.Windows.MessageBox]::Show('Это приложение из Магазина Windows. Система хранит его в служебной папке WindowsApps, куда доступ закрыт.' + "`n`n" + 'Открыть само приложение: меню «Пуск» → ввести «' + $row.Meta.Name + '».', 'NEXOR · папка приложения', 'OK', 'Information')
            return
        }
        if ($row.Meta.Kind -eq 'App') {
            $un = [string]$row.Meta.Uninstall
            $guess = ''
            if ($un -and $un -match '([A-Za-z]:\\[^"]+\\)[^"\\]+\.(exe|msi)') { $guess = $Matches[1] }
            elseif ($un -and $un -match '([A-Za-z]:\\[^"]*\\)') { $guess = $Matches[1] }
            if ($guess -and (Test-Path -LiteralPath $guess -PathType Container)) {
                Start-Process explorer.exe $guess
                return
            }
            [System.Windows.MessageBox]::Show('Для этой программы в реестре не указана папка установки — так бывает у системных компонентов (.NET, драйверы).' + "`n`n" + 'Папки для просмотра нет. Найти программу: поиск Windows → «' + $row.Meta.Name + '».', 'NEXOR · папка программы', 'OK', 'Information')
            return
        }
    }
    [System.Windows.MessageBox]::Show('У этого пункта нет папки — это запись о службе или списке, а не файл на диске.', 'NEXOR', 'OK', 'Information')
})

# ---- service toggle (отключить/включить) ----
$BtnService.Add_Click({
    $rows = @(Get-CheckedServiceRows 'off')
    if ($rows.Count -eq 0) {
        [System.Windows.MessageBox]::Show("Отметьте галочками службы, которые хотите отключить.`n`nОтключаются только службы, которые сейчас запускаются автоматически.`nВыключенные службы этим не трогаются — для них есть кнопка «Включить службу».", 'NEXOR · службы', 'OK', 'Information')
        return
    }
    $names = @($rows | ForEach-Object { [string]$_.Meta.Name })
    $list = ($names | ForEach-Object { '· ' + $_ }) -join "`n"
    $q = "Будет отключено служб: $($names.Count)`n`n$list`n`nСлужбы останавливаются и переводится в ручной запуск — сама она больше не стартует.`nЭто обратимо: кнопка «Включить службу» вернёт прежний тип запуска.`n`nПродолжить?"
    if ([System.Windows.MessageBox]::Show($q, 'NEXOR · службы', [System.Windows.MessageBoxButton]::YesNo, [System.Windows.MessageBoxImage]::Question) -ne [System.Windows.MessageBoxResult]::Yes) { return }

    $orig = Read-NexorServiceOrig
    $ok = 0
    $fail = @()
    foreach ($row in $rows) {
        $name = [string]$row.Meta.Name
        try {
            $svc = Get-Service -Name $name -ErrorAction Stop
            # Запоминаем и тип запуска, и работала ли служба: чтобы «Включить»
            # вернуло ровно то, что было, а не «Автоматически» вместо «Вручную».
            if (-not $orig.ContainsKey($name)) { $orig[$name] = ([string]$svc.StartType) + '|' + ([string]$svc.Status) }
            Set-Service -Name $name -StartupType Manual -ErrorAction Stop
            if ($svc.Status -eq 'Running') { Stop-Service -Name $name -Force -ErrorAction SilentlyContinue }
            $row.Meta.Raw = 3
            Update-ServiceRowText $row 'отключена'
            Log-Nexor ('служба отключена: ' + $name + ' (было ' + $orig[$name] + ')')
            $ok++
        } catch {
            $fail += ($name + ': ' + $_.Exception.Message)
            Log-Nexor ('!! служба ' + $name + ': ' + $_.Exception.Message)
        }
    }
    Save-NexorServiceOrig $orig
    try { Update-ServiceButtons } catch {}
    if ($fail.Count -eq 0) {
        [System.Windows.MessageBox]::Show("Отключено служб: $ok.`n`nВернуть как было — кнопка «Включить службу».", 'NEXOR · службы', 'OK', 'Information')
    } else {
        $msg = "Отключено: $ok, не удалось: $($fail.Count).`n`n" + ($fail -join "`n") + "`n`nЧаще всего не хватает прав — запустите NEXOR от имени администратора."
        [System.Windows.MessageBox]::Show($msg, 'NEXOR · службы', 'OK', 'Warning')
    }
})
$BtnServiceOn.Add_Click({
    $rows = @(Get-CheckedServiceRows 'on')
    if ($rows.Count -eq 0) {
        [System.Windows.MessageBox]::Show("Отметьте галочками службы, которые хотите включить.`n`nВключаются службы, которые сейчас не в режиме автозапуска.", 'NEXOR · службы', 'OK', 'Information')
        return
    }
    $names = @($rows | ForEach-Object { [string]$_.Meta.Name })
    $list = ($names | ForEach-Object { '· ' + $_ }) -join "`n"
    $q = "Будет включено служб: $($names.Count)`n`n$list`n`nСлужбы получат прежний тип запуска и запустятся.`n`nПродолжить?"
    if ([System.Windows.MessageBox]::Show($q, 'NEXOR · службы', [System.Windows.MessageBoxButton]::YesNo, [System.Windows.MessageBoxImage]::Question) -ne [System.Windows.MessageBoxResult]::Yes) { return }

    $orig = Read-NexorServiceOrig
    $ok = 0
    $fail = @()
    foreach ($row in $rows) {
        $name = [string]$row.Meta.Name
        try {
            $restore = 'Automatic'
            $wasRunning = $true
            if ($orig.ContainsKey($name) -and $orig[$name]) {
                $parts = @(([string]$orig[$name]) -split '\|')
                if ($parts[0]) { $restore = $parts[0] }
                if ($parts.Count -gt 1) { $wasRunning = ($parts[1] -eq 'Running') }
            }
            Set-Service -Name $name -StartupType $restore -ErrorAction Stop
            # Запускаем только если служба работала до отключения: ручную службу,
            # которая и не работала, поднимать не надо.
            if ($wasRunning) { Start-Service -Name $name -ErrorAction SilentlyContinue }
            $rawMap = @{ 'Boot' = 0; 'System' = 1; 'Automatic' = 2; 'Manual' = 3; 'Disabled' = 4 }
            $row.Meta.Raw = if ($rawMap.ContainsKey($restore)) { $rawMap[$restore] } else { 2 }
            Update-ServiceRowText $row 'включена'
            Log-Nexor ('служба включена: ' + $name + ' (тип ' + $restore + ', работала: ' + $wasRunning + ')')
            $ok++
        } catch {
            $fail += ($name + ': ' + $_.Exception.Message)
            Log-Nexor ('!! служба ' + $name + ': ' + $_.Exception.Message)
        }
    }
    try { Update-ServiceButtons } catch {}
    if ($fail.Count -eq 0) {
        [System.Windows.MessageBox]::Show("Включено служб: $ok.", 'NEXOR · службы', 'OK', 'Information')
    } else {
        $msg = "Включено: $ok, не удалось: $($fail.Count).`n`n" + ($fail -join "`n") + "`n`nЧаще всего не хватает прав — запустите NEXOR от имени администратора."
        [System.Windows.MessageBox]::Show($msg, 'NEXOR · службы', 'OK', 'Warning')
    }
})

function Get-CheckedServiceRows {
    param([string]$mode)
    $rows = @($Global:AllRows | Where-Object { $_.IsChecked -and $_.Meta -and $_.Meta.Kind -eq 'Service' -and $_.Meta.CanToggle })
    if ($mode -eq 'off') { return @($rows | Where-Object { $_.Meta.Raw -eq 2 }) }
    return @($rows | Where-Object { $_.Meta.Raw -ne 2 })
}

function Update-ServiceButtons {
    $off = @(Get-CheckedServiceRows 'off')
    $on = @(Get-CheckedServiceRows 'on')
    $BtnService.IsEnabled = ($off.Count -gt 0)
    $BtnService.Content = if ($off.Count -gt 1) { 'Отключить выбранные (' + $off.Count + ')' } else { 'Отключить службу' }
    $BtnServiceOn.IsEnabled = ($on.Count -gt 0)
    $BtnServiceOn.Content = if ($on.Count -gt 1) { 'Включить выбранные (' + $on.Count + ')' } else { 'Включить службу' }
}

function Get-NexorServiceStore {
    $dir = Join-Path $env:LOCALAPPDATA 'NEXOR'
    if (-not [System.IO.Directory]::Exists($dir)) {
        try { [void][System.IO.Directory]::CreateDirectory($dir) } catch {}
    }
    return (Join-Path $dir 'service-orig.json')
}

function Read-NexorServiceOrig {
    $map = @{}
    $p = Get-NexorServiceStore
    if (Test-Path -LiteralPath $p) {
        try {
            $o = Get-Content -LiteralPath $p -Raw -Encoding UTF8 | ConvertFrom-Json
            if ($o) { foreach ($pr in $o.PSObject.Properties) { $map[$pr.Name] = [string]$pr.Value } }
        } catch {}
    }
    return $map
}

function Save-NexorServiceOrig {
    param($map)
    try { ($map | ConvertTo-Json -Depth 3) | Set-Content -LiteralPath (Get-NexorServiceStore) -Encoding UTF8 } catch {}
}

function Update-ServiceRowText {
    param($row, [string]$text)
    try {
        $row.Detail = ($row.Detail + ' [' + $text + ', ' + (Get-Date -Format 'HH:mm') + ']')
    } catch {}
}

# ---- registry leftovers after uninstall (Revo-like, but with backup and confirmation) ----
function Get-AppRegistryResidue($app) {
    $name = [string]$app.Name
    $pub = [string]$app.Publisher
    $res = [pscustomobject]@{ Paths = @(); Info = @() }
    if (-not $name) { return $res }
    $paths = New-Object System.Collections.ArrayList
    $info = New-Object System.Collections.ArrayList

    # Ключ Uninstall — только справка: им владеет штатный деинсталлятор,
    # а совпадение по «похожему» имени может задеть запись соседнего продукта.
    if ($app.RegistryPath -and (Test-Path -LiteralPath ([string]$app.RegistryPath))) {
        [void]$info.Add([string]$app.RegistryPath)
    }

    # Верхний уровень Software: ключ относится к программе, только если его имя
    # действительно её (а не просто «Microsoft» или «Google»).
    $roots = @('HKCU:\Software', 'HKLM:\SOFTWARE', 'HKLM:\SOFTWARE\WOW6432Node')
    foreach ($root in $roots) {
        try {
            foreach ($k in @(Get-ChildItem -LiteralPath $root -ErrorAction SilentlyContinue)) {
                $leaf = $k.PSChildName
                if (-not $leaf) { continue }
                if (Test-NexorResidueLeaf $leaf $name $pub) { [void]$paths.Add($k.PSPath) }
            }
        } catch { }
    }

    # Записи Uninstall с тем же названием — показываем, но не удаляем.
    foreach ($root in @('HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall',
                        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall',
                        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall')) {
        try {
            foreach ($k in @(Get-ChildItem -LiteralPath $root -ErrorAction SilentlyContinue)) {
                $p = Get-ItemProperty -LiteralPath $k.PSPath -ErrorAction SilentlyContinue
                $dn = [string]$p.DisplayName
                if ($dn -and (($dn -ieq $name) -or (Test-NexorResidueLeaf $dn $name $pub))) {
                    [void]$info.Add($k.PSPath)
                }
            }
        } catch { }
    }

    $res.Paths = @($paths | Sort-Object -Unique)
    $res.Info = @($info | Sort-Object -Unique)
    return $res
}
function Export-AppRegistryResidue($paths, [string]$appName) {
    $dir = Join-Path $env:LOCALAPPDATA 'NEXOR\registry-backups'
    try { New-Item -ItemType Directory -Path $dir -Force | Out-Null } catch { return '' }
    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    $safeName = $appName -replace '[^A-Za-zА-Яа-я0-9_.-]', '_'
    $files = @(); $i = 0
    foreach ($p in $paths) {
        $native = $p -replace '^Microsoft\.PowerShell\.Core\\Registry::', ''
        $native = $native -replace '^HKEY_CURRENT_USER:', 'HKCU' -replace '^HKEY_LOCAL_MACHINE:', 'HKLM'
        $file = Join-Path $dir ($safeName + '-' + $stamp + '-' + $i + '.reg')
        try { & reg.exe export $native $file /y 2>$null | Out-Null; if (Test-Path -LiteralPath $file) { $files += $file; $i++ } } catch { }
    }
    return ($files -join "`n")
}
function Remove-AppRegistryResidue($paths) {
    $ok = 0; $fail = 0
    # Общие «зонтичные» ключи не удаляем ни при каких обстоятельствах:
    # внутри них живут десятки других программ.
    $blocked = @('HKEY_CURRENT_USER\SOFTWARE', 'HKEY_LOCAL_MACHINE\SOFTWARE',
                 'HKEY_CURRENT_USER\SOFTWARE\MICROSOFT', 'HKEY_LOCAL_MACHINE\SOFTWARE\MICROSOFT',
                 'HKEY_LOCAL_MACHINE\SOFTWARE\WOW6432NODE', 'HKEY_LOCAL_MACHINE\SOFTWARE\WOW6432NODE\MICROSOFT')
    foreach ($p in $paths) {
        $native = (([string]$p -replace '^Microsoft\.PowerShell\.Core\\Registry::', '').ToUpperInvariant()).TrimEnd('\')
        try {
            if ($blocked -contains $native) { $fail++; continue }
            if (Test-Path -LiteralPath $p) { Remove-Item -LiteralPath $p -Recurse -Force -ErrorAction Stop; $ok++ }
        } catch { $fail++ }
    }
    return [pscustomobject]@{ Ok = $ok; Fail = $fail }
}
function Show-AppResidueAfterUninstall($proc, $paths, [string]$appName, [string]$backup, $infoKeys) {
    $left = @($paths | Where-Object { $_ -and (Test-Path -LiteralPath $_) })
    $infoLeft = @($infoKeys | Where-Object { $_ -and (Test-Path -LiteralPath $_) })
    if ($left.Count -eq 0 -and $infoLeft.Count -eq 0) { return }

    $infoLine = ''
    if ($infoLeft.Count -gt 0) {
        $infoLine = "`n`nЗаписи в списке программ (только показаны, не удаляются): " + $infoLeft.Count
    }
    $backupLine = if ($backup) { "`n`nРезервная копия: $backup" } else { '' }

    if ($left.Count -eq 0) {
        $q = "Штатный деинсталлятор завершён.`n`nСвоих ключей в реестре не осталось.$infoLine$backupLine"
        [System.Windows.MessageBox]::Show($q, 'NEXOR · остатки в реестре', 'OK', 'Information') | Out-Null
        return
    }

    $list = ($left | Select-Object -First 12 | ForEach-Object { ($_ -replace '^Microsoft\.PowerShell\.Core\\Registry::','') }) -join "`n"
    $more = if ($left.Count -gt 12) { "`n… и ещё $($left.Count - 12) записей" } else { '' }
    $q = "Штатный деинсталлятор завершён.`n`nОстались ключи реестра для «$appName»:`n$list$more$infoLine$backupLine`n`nУдалить эти остатки сейчас?"
    if ([System.Windows.MessageBox]::Show($q, 'NEXOR · остатки в реестре', [System.Windows.MessageBoxButton]::YesNo, [System.Windows.MessageBoxImage]::Warning) -eq [System.Windows.MessageBoxResult]::Yes) {
        $r = Remove-AppRegistryResidue $left
        [System.Windows.MessageBox]::Show("Удалено записей: $($r.Ok)`nНе удалось удалить: $($r.Fail)`n`nРезервная копия сохранена перед изменением.", 'NEXOR · реестр', 'OK', 'Information') | Out-Null
        Log-Nexor ('очистка реестра после удаления ' + $appName + ': удалено ' + $r.Ok + ', ошибок ' + $r.Fail)
    }
}
# ---- uninstall program ----
$BtnUninstall.Add_Click({
    $row = $ListFindings.SelectedItem
    if (-not $row -or -not $row.Meta) { return }
    $m = $row.Meta
    if ($m.Kind -eq 'Appx') {
        $pkg = $m.Pkg
        $q = "Встроенное приложение Windows:`n$($m.Name)`n`nУдалится штатными средствами системы (без корзины).`nВернуть можно через Магазин Microsoft.`n`nПродолжить?"
        if ([System.Windows.MessageBox]::Show($q, 'NEXOR · удаление приложения', [System.Windows.MessageBoxButton]::YesNo, [System.Windows.MessageBoxImage]::Question) -ne [System.Windows.MessageBoxResult]::Yes) { return }
        try {
            Remove-AppxPackage -Package $pkg -ErrorAction Stop
            [System.Windows.MessageBox]::Show('Приложение удалено.', 'NEXOR', 'OK', 'Information')
        } catch {
            [System.Windows.MessageBox]::Show("Не удалось удалить: $($_.Exception.Message)", 'NEXOR', 'OK', 'Warning')
        }
        return
    }
    # обычная программа: запускаем её штатный деинсталлятор
    $un = [string]$m.Uninstall
    if (-not $un -or $un.Trim().Length -eq 0) {
        [System.Windows.MessageBox]::Show('У этой программы нет деинсталлятора — она удалена нестандартно.', 'NEXOR', 'OK', 'Information')
        return
    }
    $q = "Программа: $($m.Name)`n`nNEXOR запустит штатный деинсталлятор.`nСам NEXOR ничего не удаляет — удаление произойдёт`nчерез стандартное окно программы.`n`nПродолжить?"
    if ([System.Windows.MessageBox]::Show($q, 'NEXOR · удаление программы', [System.Windows.MessageBoxButton]::YesNo, [System.Windows.MessageBoxImage]::Question) -ne [System.Windows.MessageBoxResult]::Yes) { return }
    try {
        # Разбор строки деинсталлятора — общая функция в Scanner.ps1.
        # Она понимает MsiExec.exe /X{GUID}, %переменные%, кавычки и аргументы.
        $cmd = Parse-UninstallCommand $un
        $exe = [string]$cmd.Exe
        $args = if ($cmd.Args) { $cmd.Args } else { $null }
        if (-not $exe -or -not (Test-Path -LiteralPath $exe)) {
            [System.Windows.MessageBox]::Show("Файл деинсталлятора не найден.`n`n" + $exe + "`n`nПохоже, программа удалена не полностью. Остатки можно посмотреть в реестре вручную.", 'NEXOR', 'OK', 'Warning')
            return
        }
        # Снимаем список до удаления: после деинсталлятора часть ключей уже исчезнет.
        $residue = Get-AppRegistryResidue $m
        $backup = Export-AppRegistryResidue (@($residue.Paths) + @($residue.Info)) ([string]$m.Name)
        $unProc = if ($args) { Start-Process -FilePath $exe -ArgumentList $args -PassThru } else { Start-Process -FilePath $exe -PassThru }
        $TxtStatus.Text = 'Идёт удаление: ' + $m.Name
        Log-Nexor ('запущен деинсталлятор: ' + $m.Name + ' [' + $exe + ' ' + $args + ']')
        try { $unProc.WaitForExit() } catch { }
        Start-Sleep -Milliseconds 700
        Show-AppResidueAfterUninstall $unProc $residue.Paths ([string]$m.Name) $backup $residue.Info
        $TxtStatus.Text = 'Удаление завершено: ' + $m.Name
    } catch {
        [System.Windows.MessageBox]::Show("Не удалось запустить деинсталлятор: $($_.Exception.Message)", 'NEXOR', 'OK', 'Warning')
    }
})

# ---- delete selected ----
$BtnDelete.Add_Click({
    # Удаляем ТОЛЬКО строки, которые движок признал удаляемыми (CanDelete).
    # У остальных галочка заблокирована, но проверяем ещё раз: рассинхрон
    # интерфейса и данных не должен стоить пользователю папки с программой.
    $sel = @(Get-SectionRows ([string]$Global:Section) | Where-Object { $_.IsChecked -and $_.CanDelete })
    if ($sel.Count -eq 0) {
        [System.Windows.MessageBox]::Show('Ничего не отмечено. Галочка ставится только у того, что NEXOR считает безопасным.', 'NEXOR', 'OK', 'Information')
        return
    }

    $targets = New-Object System.Collections.Generic.List[string]
    $seenTargets = New-Object System.Collections.Generic.HashSet[string]
    $skipped = @()
    foreach ($row in $sel) {
        foreach ($p in (($row.Path -split "`n") | Where-Object { $_.Trim().Length -gt 0 })) {
            $pp = $p.Trim()
            if ($pp -match '→') { continue }
            if (-not (Test-Path -LiteralPath $pp)) { continue }
            if (-not (Test-NexorDriveAllowed $pp)) {
                $skipped += ($pp + '  - диск не разрешён в настройках')
                continue
            }
            $safeExact = $false
            if ($Global:NexorSafeExact) {
                foreach ($ex in $Global:NexorSafeExact) { if ($pp -match $ex) { $safeExact = $true; break } }
            }
            if (-not $safeExact -and $Global:NexorDeny) {
                $deny = $false
                foreach ($pat in $Global:NexorDeny) { if ($pp -match $pat) { $deny = $true; break } }
                if ($deny) { $skipped += ($pp + '  - системная папка, защищена'); continue }
            }
            # Проверку на программы делаем только в зонах установки программ.
            # Temp и кэши могут содержать скачанные установщики — это нормальный мусор.
            if ((Test-Path -LiteralPath $pp -PathType Container) -and
                ($pp -match '(?i)^[A-Za-z]:\\(Program Files|Program Files \(x86\)|ProgramData)\\')) {
                $isCache = $false
                foreach ($sub in $Global:NexorSafeSub) {
                    if ($pp -match ('(?i)' + [regex]::Escape($sub))) { $isCache = $true; break }
                }
                if (-not $isCache) {
                    $hasBin = $false
                    try {
                        $hasBin = [bool](Get-ChildItem -LiteralPath $pp -Recurse -Depth 1 -File -Force -EA SilentlyContinue |
                            Where-Object { $_.Extension -in '.exe','.dll','.sys','.msi','.msix','.appx' } |
                            Select-Object -First 1)
                    } catch {}
                    if ($hasBin) { $skipped += ($pp + '  - внутри есть программы'); continue }
                }
            }
            if ($Global:NexorExclude.Count -gt 0 -and (Test-NexorUnderFolder $pp $Global:NexorExclude)) { $skipped += ($pp + '  - исключённая папка'); continue }
            if ($seenTargets.Add($pp)) { $targets.Add($pp) }
        }
    }

    if ($targets.Count -eq 0) {
        [System.Windows.MessageBox]::Show('У выбранных пунктов нет файлов для удаления — они либо уже удалены, либо содержат только описание (службы, записи реестра).', 'NEXOR', 'OK', 'Information')
        return
    }

    # Проверяем, что все целевые диски — NTFS: только там Корзина реально работает.
    # На FAT32/exFAT удаление окончательное, и мы честно предупреждаем об этом.
    $nonNtfs = @()
    foreach ($p in $targets) {
        $root = [System.IO.Path]::GetPathRoot($p)
        $drive = [System.IO.DriveInfo]::GetDrives() | Where-Object { $_.Name -eq $root } | Select-Object -First 1
        if ($drive -and $drive.DriveFormat -ne 'NTFS') { $nonNtfs += $p }
    }
    $recycleNote = if ($nonNtfs.Count -gt 0) { "`n`nВНИМАНИЕ: на диске " + [System.IO.Path]::GetPathRoot($nonNtfs[0]) + " Корзины нет — удаление будет окончательным." } else { '' }

    $preview = ($targets | Select-Object -First 12) -join "`n"
    $more = if ($targets.Count -gt 12) { "`n… и ещё " + ($targets.Count - 12) + ' шт.' } else { '' }
    $msg = "Будет отправлено в Корзину (содержимое папок — папки останутся):`n`n" + $preview + $more + "`n`nВсего объектов: " + $targets.Count + $recycleNote + "`n`nФайлы, занятые работающими программами, будут пропущены без вопросов — их число покажем в конце.`n`nПродолжить?"
    $ans = [System.Windows.MessageBox]::Show($msg, 'NEXOR · подтверждение удаления', [System.Windows.MessageBoxButton]::YesNo, [System.Windows.MessageBoxImage]::Warning)
    if ($ans -ne [System.Windows.MessageBoxResult]::Yes) { return }

    $ok = 0; $fail = 0; $failedPaths = @(); $okItems = 0; $busy = 0; $deletedBytes = [long]0
    Log-Nexor ('удаление: путей ' + $targets.Count + ', из них не-NTFS ' + $nonNtfs.Count)
    foreach ($p in $targets) {
        $targetOk = $true
        if (Test-Path -LiteralPath $p -PathType Container) {
            # Для кэшей и временных папок удаляем СОДЕРЖИМОЕ, а не саму папку:
            # установщики и службы ожидают, что %TEMP% и кэш-папки существуют.
            $leaf = Split-Path -Leaf $p
            $isCacheFolder = $leaf -match '(?i)^(temp|tmp|cache|caches|g?pu?cache|dxcache|shadercache|grshadercache|dawnvcache|code cache|logs?|crashdump?s?|crashpad|minidump|inetcache|webcache|scoped dir|updater|cache2)$'
            if ($isCacheFolder) {
                foreach ($child in @(Get-ChildItem -LiteralPath $p -Force -EA SilentlyContinue)) {
                    # Занятый файл (Chrome, Discord держат кэш открытым) пропускаем
                    # без единого окна — он всё равно не удалится.
                    if (-not $child.PSIsContainer) {
                        if (Test-NexorFileBusy $child.FullName) { $busy++; continue }
                    }
                    if (Remove-NexorPathToRecycle $child.FullName) {
                        $okItems++
                    } else {
                        $targetOk = $false
                        $failedPaths += $child.FullName
                    }
                }
                Log-Nexor ('-> содержимое: ' + $p + ' (занятых пропущено всего: ' + $busy + ')')
            } else {
                if (Remove-NexorPathToRecycle $p) {
                    Log-Nexor ('-> папка: ' + $p)
                    $okItems++
                } else {
                    $targetOk = $false
                    $failedPaths += $p
                }
            }
        } else {
            if (Test-NexorFileBusy $p) {
                $busy++
            } elseif (Remove-NexorPathToRecycle $p) {
                Log-Nexor ('-> файл: ' + $p)
                $okItems++
            } else {
                $targetOk = $false
                $failedPaths += $p
            }
        }
        if ($targetOk) { $ok++ } else { $fail++ }
    }

    # Удаляем из списка только строки, чьи файлы реально отправлены в Корзину.
    foreach ($row in $sel) {
        $rowPaths = @(($row.Path -split "`n") | Where-Object { $_.Trim().Length -gt 0 -and $_ -notmatch '→' })
        $allOk = $true
        foreach ($rp in $rowPaths) {
            $rp = $rp.Trim()
            if (-not (Test-Path -LiteralPath $rp)) { continue }
            # Папку кэша мы не удаляем — считаем выполненным, если она пуста.
            if ((Test-Path -LiteralPath $rp -PathType Container) -and
                -not (Get-ChildItem -LiteralPath $rp -Force -EA SilentlyContinue | Select-Object -First 1)) { continue }
            $allOk = $false; break
        }
        if ($allOk -and $rowPaths.Count -gt 0) { $deletedBytes += [long]$row.SizeBytes; $Global:AllRows.Remove($row) }
    }
    Apply-Filter $Global:FilterSev
    Update-Stats
    Update-Chips
    Update-LifetimeStats

    $msg2 = "Готово.`n`nУдалено объектов: $ok из $($targets.Count). Внутри них файлов и папок: $okItems.`nОшибок: $fail`n`nМесто освободится после очистки Корзины."
    if ($busy -gt 0) {
        $msg2 += "`n`nПропущено занятых файлов: $busy.`nИх держат открытыми работающие программы (браузер, Discord, Steam и т. п.). Закройте их и проверьте раздел ещё раз — эти файлы уйдут."
    }
    if ($skipped.Count -gt 0) {
        $msg2 += "`n`nПропущено по безопасности: " + $skipped.Count + "`n" + (($skipped | Select-Object -First 6) -join "`n")
    }
    if ($fail -gt 0) {
        $msg2 += "`n`nНе удалось:`n" + (($failedPaths | Select-Object -First 8) -join "`n")
    }
    $msg2 += "`n`nВернуть файлы можно из Корзины — кнопка «Корзина» на нижней панели."
    Add-NexorHistory ([pscustomobject]@{
        kind = 'delete'; time = (Get-Date).ToString('o')
        ok = $ok; fail = $fail; busy = $busy; items = $okItems; bytes = $deletedBytes
    })
    [System.Windows.MessageBox]::Show($msg2, 'NEXOR', 'OK', 'Information')
    if ($ok -gt 0) {
        $ansBin = [System.Windows.MessageBox]::Show('Очистить Корзину сейчас? Освободить место сразу — файлы уже не вернуть.', 'NEXOR · Корзина', [System.Windows.MessageBoxButton]::YesNo, [System.Windows.MessageBoxImage]::Question)
        if ($ansBin -eq [System.Windows.MessageBoxResult]::Yes) {
            try {
                Clear-RecycleBin -Force -ErrorAction Stop
                [System.Windows.MessageBox]::Show('Корзина очищена — место освобождено.', 'NEXOR', 'OK', 'Information') | Out-Null
            } catch {
                [System.Windows.MessageBox]::Show('Не удалось очистить Корзину: ' + $_.Exception.Message, 'NEXOR', 'OK', 'Warning') | Out-Null
            }
        }
    }
})

# ---- report ----
$BtnReport.Add_Click({
    if ($Global:AllRows.Count -eq 0) {
        [System.Windows.MessageBox]::Show('Сначала выполните сканирование.', 'NEXOR', 'OK', 'Information')
        return
    }
    Add-Type -AssemblyName System.Windows.Forms
    $dlg = New-Object System.Windows.Forms.SaveFileDialog
    $dlg.Filter = 'HTML-отчёт (*.html)|*.html'
    $dlg.FileName = 'NEXOR-report-' + (Get-Date -Format 'yyyy-MM-dd-HHmm') + '.html'
    if ($dlg.ShowDialog() -ne 'OK') { return }
    Export-NexorReport -Rows $Global:AllRows -Path $dlg.FileName
    Start-Process $dlg.FileName
})

function Export-NexorReport {
    param($Rows, $Path)
    $safe = @($Rows | Where-Object { $_.SevKey -eq 'Safe' })
    $caution = @($Rows | Where-Object { $_.SevKey -eq 'Caution' })
    $never = @($Rows | Where-Object { $_.SevKey -eq 'Never' })
    $safeB = ($safe | Measure-Object -Property SizeBytes -Sum).Sum
    if ($null -eq $safeB) { $safeB = 0 }
    $H = { param($s) [System.Net.WebUtility]::HtmlEncode([string]$s) }

    $sb = New-Object System.Text.StringBuilder
    [void]$sb.AppendLine('<!DOCTYPE html><html lang="ru"><head><meta charset="utf-8"><title>NEXOR - отчет</title>')
    $css = @'
<style>
* { box-sizing: border-box; margin: 0; padding: 0; }
body { background: #090a0c; color: #e8eaed; font-family: 'Segoe UI', system-ui, sans-serif; padding: 40px 28px 60px; }
.wrap { max-width: 1100px; margin: 0 auto; }
.head { display: flex; align-items: center; gap: 16px; margin-bottom: 8px; }
.logo { width: 46px; height: 46px; border-radius: 12px; background: linear-gradient(135deg,#e8eaed,#9ba3ae); display: flex; align-items: center; justify-content: center; font-size: 24px; font-weight: 800; color: #0b0d10; }
h1 { font-size: 26px; letter-spacing: 3px; }
.sub { color: #8a8f98; font-size: 13px; margin-top: 2px; }
.meta { color: #707682; font-size: 12px; margin: 18px 0 28px; }
.cards { display: grid; grid-template-columns: repeat(4,1fr); gap: 14px; margin-bottom: 34px; }
.card { background: #14161a; border: 1px solid #1f2228; border-radius: 14px; padding: 16px; }
.card .k { font-size: 11px; text-transform: uppercase; letter-spacing: .6px; }
.card .v { font-size: 26px; font-weight: 700; margin-top: 6px; }
.card .n { font-size: 11px; color: #8a8f98; margin-top: 4px; }
h2 { font-size: 14px; text-transform: uppercase; letter-spacing: 1px; color: #8a8f98; margin: 30px 0 14px; }
.item { background: #14161a; border: 1px solid #1f2228; border-radius: 12px; padding: 16px 18px; margin-bottom: 10px; }
.item h3 { font-size: 15px; margin-bottom: 4px; }
.badge { display: inline-block; font-size: 10px; font-weight: 700; letter-spacing: .5px; padding: 3px 9px; border-radius: 8px; margin-bottom: 10px; }
.safe { background:#12301f; color:#3dd68c; } .caution { background:#33260c; color:#ffb020; }
.never { background:#35171b; color:#ff5c5c; } .info { background:#1b1e24; color:#a6acb6; }
.desc { color: #c6cbd3; font-size: 13px; line-height: 1.6; margin: 8px 0; }
.how { background: #101317; border-left: 3px solid #9ba3ae; border-radius: 6px; padding: 10px 12px; font-size: 12.5px; color: #c6cbd3; line-height: 1.6; margin: 10px 0; }
.path { background: #0b0d10; border: 1px solid #1b1e24; border-radius: 8px; padding: 9px 12px; font-family: Consolas, monospace; font-size: 11.5px; color: #9aa1ac; white-space: pre-wrap; word-break: break-all; margin-top: 8px; }
.size { color: #8a8f98; font-size: 11.5px; margin-top: 8px; }
.foot { color: #565b63; font-size: 11px; margin-top: 40px; padding-top: 16px; border-top: 1px solid #1b1e24; }
</style></head><body><div class="wrap">
'@
    [void]$sb.AppendLine($css)
    [void]$sb.AppendLine('<div class="head"><div class="logo">N</div><div><h1>NEXOR</h1><div class="sub">Аудит системы · отчёт</div></div></div>')
    [void]$sb.AppendLine('<div class="meta">' + (Get-Date -Format 'dd.MM.yyyy HH:mm') + ' · ' + (& $H $env:COMPUTERNAME) + ' · пользователь ' + (& $H $env:USERNAME) + '</div>')
    [void]$sb.AppendLine('<div class="cards">')
    [void]$sb.AppendLine('<div class="card"><div class="k" style="color:#3dd68c">Безопасно удалить</div><div class="v">' + $safe.Count + '</div><div class="n">' + (Format-Size $safeB) + '</div></div>')
    [void]$sb.AppendLine('<div class="card"><div class="k" style="color:#ffb020">Проверить вручную</div><div class="v">' + $caution.Count + '</div><div class="n">требует решения</div></div>')
    [void]$sb.AppendLine('<div class="card"><div class="k" style="color:#ff5c5c">Не удалять</div><div class="v">' + $never.Count + '</div><div class="n">служебное</div></div>')
    [void]$sb.AppendLine('<div class="card"><div class="k" style="color:#d8dce3">Освобождаемо</div><div class="v">' + (Format-Size $safeB) + '</div><div class="n">безопасно</div></div>')
    [void]$sb.AppendLine('</div>')

    foreach ($grp in @(
        @{ T = 'Безопасно удалить'; Key = 'Safe'; Css = 'safe' },
        @{ T = 'Проверить вручную'; Key = 'Caution'; Css = 'caution' },
        @{ T = 'Не удалять'; Key = 'Never'; Css = 'never' },
        @{ T = 'Справка'; Key = 'Info'; Css = 'info' }
    )) {
        $items = @($Rows | Where-Object { $_.SevKey -eq $grp.Key })
        if ($items.Count -eq 0) { continue }
        [void]$sb.AppendLine('<h2>' + (& $H $grp.T) + ' (' + $items.Count + ')</h2>')
        foreach ($i in $items) {
            [void]$sb.AppendLine('<div class="item">')
            [void]$sb.AppendLine('<span class="badge ' + $grp.Css + '">' + (& $H $i.Category.ToUpper()) + '</span>')
            [void]$sb.AppendLine('<h3>' + (& $H $i.Title) + '</h3>')
            [void]$sb.AppendLine('<div class="desc">' + (& $H $i.Detail) + '</div>')
            [void]$sb.AppendLine('<div class="how">' + (& $H $i.How) + '</div>')
            if ($i.Path -and $i.Path.Trim().Length -gt 0) { [void]$sb.AppendLine('<div class="path">' + (& $H $i.Path) + '</div>') }
            if ($i.SizeBytes -gt 0) { [void]$sb.AppendLine('<div class="size">Занимает: ' + (Format-Size ([long]$i.SizeBytes)) + '</div>') }
            [void]$sb.AppendLine('</div>')
        }
    }
    [void]$sb.AppendLine('<div class="foot">Отчёт создан программой NEXOR. Сканирование только читает данные - ни один файл не изменён и не удалён. Решение об удалении принимает пользователь.</div>')
    [void]$sb.AppendLine('</div></body></html>')
    [System.IO.File]::WriteAllText($Path, $sb.ToString(), (New-Object System.Text.UTF8Encoding($false)))
}

$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

$drivesText = (@(Get-NexorDriveLetters) -join ', ')
$TxtAdmin.Text = $(if ($admin) { 'режим: администратор · диски: ' + $drivesText } else { 'обычный пользователь · диски: ' + $drivesText }) + ' · NEXOR ' + $Global:NexorVersion

# ===================== МОНИТОРИНГ =====================
# Все датчики читаются в фоновом потоке и пишутся в общую таблицу $Global:MonSync.
# Каждый источник заключён в try: если на другом ПК датчика нет — показывается «—», окно не падает.
$MonitorPage = G 'MonitorPage'; $MonClock = G 'MonClock'; $MonSubtitle = G 'MonSubtitle'
$MonCpuVal = G 'MonCpuVal'; $MonCpuTemp = G 'MonCpuTemp'; $MonCpuArc = G 'MonCpuArc'; $MonCpuName = G 'MonCpuName'; $MonCpuFreq = G 'MonCpuFreq'
$MonRamVal = G 'MonRamVal'; $MonRamUsed = G 'MonRamUsed'; $MonRamBar = G 'MonRamBar'; $MonRamSlots = G 'MonRamSlots'
$MonDiskVal = G 'MonDiskVal'; $MonDiskInfo = G 'MonDiskInfo'; $MonDiskBar = G 'MonDiskBar'; $MonDiskList = G 'MonDiskList'
$MonGpuVal = G 'MonGpuVal'; $MonGpuTemp = G 'MonGpuTemp'; $MonGpuArc = G 'MonGpuArc'; $MonGpuName = G 'MonGpuName'; $MonGpuVram = G 'MonGpuVram'
$MonNetVal = G 'MonNetVal'; $MonNetInfo = G 'MonNetInfo'
$MonUptime = G 'MonUptime'; $MonProcesses = G 'MonProcesses'
$MonFoot = G 'MonFoot'; $MonHint = G 'MonHint'; $MonSystemInfo = G 'MonSystemInfo'
$BtnMonitor = G 'BtnMonitor'; $BtnMonBack = G 'BtnMonBack'
$Global:MonSync = $null; $Global:MonPs = $null; $Global:MonRs = $null; $Global:MonHandle = $null
$Global:MonDiskFills = @{}; $Global:MonSysBuilt = $false
if ($LogoImg2) { $LogoImg2.Source = $logoBmp }

function Set-MonArc($arc, [double]$pct) {
    if (-not $arc) { return }
    $p = [math]::Max(0, [math]::Min(100, $pct))
    $circ = [math]::PI * 68
    $col = New-Object System.Windows.Media.DoubleCollection
    $col.Add([math]::Max(0.5, $p / 100 * $circ)); $col.Add($circ)
    $arc.StrokeDashArray = $col
    $arc.Opacity = if ($p -le 0.5) { 0 } else { 1 }
}
function Set-MonBar($bar, [double]$pct) {
    if (-not $bar) { return }
    $w = 0; try { $w = $bar.Parent.ActualWidth } catch {}
    if ($w -le 0) { $w = 290 }
    $bar.Width = [math]::Max(0, $w * [math]::Max(0, [math]::Min(100, $pct)) / 100)
}
function Get-TempBrush([double]$t) {
    if ($t -ge 80) { return (Brush '#FF5C5C') }
    if ($t -ge 65) { return (Brush '#FFB020') }
    return (Brush '#E8EAED')
}
function Format-MonSize([double]$b) {
    if ($b -ge 1TB) { return ('{0:N1} ТБ' -f ($b / 1TB)) }
    if ($b -ge 1GB) { return ('{0:N0} ГБ' -f ($b / 1GB)) }
    return ('{0:N0} МБ' -f ($b / 1MB))
}
function Format-MonSpeed([double]$bps) {
    if ($bps -ge 1MB) { return ('{0:N1} МБ/с' -f ($bps / 1MB)) }
    if ($bps -ge 1KB) { return ('{0:N0} КБ/с' -f ($bps / 1KB)) }
    return ('{0:N0} Б/с' -f $bps)
}

# --- статические сведения (собираются один раз при первом открытии) ---
function Add-MonInfoRow([string]$label, [string]$value) {
    $g = New-Object Windows.Controls.Grid
    $g.Margin = New-Object Windows.Thickness -ArgumentList 0,0,0,9
    $c1 = New-Object Windows.Controls.ColumnDefinition; $c1.Width = New-Object Windows.GridLength -ArgumentList 175; [void]$g.ColumnDefinitions.Add($c1)
    $c2 = New-Object Windows.Controls.ColumnDefinition; $c2.Width = New-Object Windows.GridLength -ArgumentList 1, ([Windows.GridUnitType]::Star); [void]$g.ColumnDefinitions.Add($c2)
    $t1 = New-Object Windows.Controls.TextBlock; $t1.Text = $label; $t1.FontSize = 11; $t1.Foreground = (Brush '#707682'); $t1.TextWrapping = 'Wrap'; $t1.Margin = New-Object Windows.Thickness -ArgumentList 0,0,12,0; $t1.VerticalAlignment = 'Top'
    $t2 = New-Object Windows.Controls.TextBlock; $t2.Text = $value; $t2.FontSize = 12.5; $t2.Foreground = (Brush '#E8EAED'); $t2.TextWrapping = 'Wrap'
    [void]$g.Children.Add($t1); [void]$g.Children.Add($t2)
    [Windows.Controls.Grid]::SetColumn($t2, 1)
    [void]$MonSystemInfo.Children.Add($g)
}
function Add-MonInfoHead([string]$text) {
    $t = New-Object Windows.Controls.TextBlock; $t.Text = $text; $t.FontSize = 9.5; $t.FontWeight = [Windows.FontWeights]::SemiBold; $t.Foreground = (Brush '#9BA3AE')
    $t.Margin = New-Object Windows.Thickness -ArgumentList 0,4,0,10
    [void]$MonSystemInfo.Children.Add($t)
}
function Build-MonSystemInfo($sys) {
    $MonSystemInfo.Children.Clear()
    Add-MonInfoHead 'СИСТЕМА'
    Add-MonInfoRow 'Операционная система' ($sys.Os + '  ·  сборка ' + $sys.Build)
    Add-MonInfoRow 'Компьютер' ($sys.Manufacturer + ' ' + $sys.Model)
    Add-MonInfoRow 'Материнская плата' ($sys.BoardMaker + ' ' + $sys.Board)
    Add-MonInfoRow 'Имя компьютера' ($sys.PcName + '  ·  ' + $sys.User)

    Add-MonInfoHead 'ЖЕЛЕЗО'
    Add-MonInfoRow 'Процессор' $sys.CpuName
    Add-MonInfoRow 'Ядра / потоки' ([string]$sys.Cores + ' / ' + [string]$sys.Threads)
    Add-MonInfoRow 'Видеокарта' $sys.GpuName
    Add-MonInfoRow 'Драйвер видеокарты' $sys.GpuDriver
    Add-MonInfoRow 'Память' $sys.RamText

    Add-MonInfoHead 'НАКОПИТЕЛИ'
    foreach ($d in $sys.DiskDrives) { Add-MonInfoRow $d.Label $d.Text }

    Add-MonInfoHead 'ПРОЧЕЕ'
    Add-MonInfoRow 'Установлена' $sys.InstallDate
    Add-MonInfoRow 'Источник температуры' $sys.TempSrcText
    $Global:MonSysBuilt = $true
}
function Build-MonDiskRows($drives) {
    $MonDiskList.Children.Clear(); $Global:MonDiskFills = @{}
    foreach ($d in $drives) {
        $sp = New-Object Windows.Controls.StackPanel; $sp.Margin = New-Object Windows.Thickness -ArgumentList 0,0,0,7
        $t = New-Object Windows.Controls.TextBlock; $t.FontSize = 10.5; $t.Foreground = (Brush '#9AA1AC'); $t.Tag = $d.Id
        $track = New-Object Windows.Controls.Border; $track.Height = 5; $track.CornerRadius = New-Object Windows.CornerRadius -ArgumentList 3; $track.Background = (Brush '#1A1D22'); $track.Margin = New-Object Windows.Thickness -ArgumentList 0,4,0,0
        $fill = New-Object Windows.Controls.Border; $fill.Height = 5; $fill.CornerRadius = New-Object Windows.CornerRadius -ArgumentList 3; $fill.Background = (Brush '#9BA3AE'); $fill.HorizontalAlignment = 'Left'; $fill.Width = 0
        $track.Child = $fill
        [void]$sp.Children.Add($t); [void]$sp.Children.Add($track); [void]$MonDiskList.Children.Add($sp)
        $Global:MonDiskFills[$d.Id] = @{ Text = $t; Fill = $fill }
    }
}

# --- фоновый сборщик: работает, пока открыт экран мониторинга ---
$Global:MonScript = {
    param($sync)
    # локальная копия форматирования: функции главного окна в фоновом потоке недоступны
    function FM([double]$b) {
        if ($b -ge 1TB) { return ('{0:N1} ТБ' -f ($b / 1TB)) }
        if ($b -ge 1GB) { return ('{0:N0} ГБ' -f ($b / 1GB)) }
        return ('{0:N0} МБ' -f ($b / 1MB))
    }
    function TC($cls, $ns, $filter) {
        try {
            $a = @{ ClassName = $cls; ErrorAction = 'Stop' }
            if ($ns) { $a.Namespace = $ns }
            if ($filter) { $a.Filter = $filter }
            return @(Get-CimInstance @a)
        } catch { return @() }
    }
    function Get-SensorTemp($pattern) {
        foreach ($ns in 'root\LibreHardwareMonitor', 'root\OpenHardwareMonitor') {
            $s = TC 'Sensor' $ns $null | Where-Object { $_.SensorType -eq 'Temperature' -and ($_.Path -match $pattern -or $_.Name -match $pattern) } | Sort-Object Value -Descending | Select-Object -First 1
            if ($s) { return @{ V = [math]::Round([double]$s.Value); S = 'датчик LibreHardwareMonitor' } }
        }
        return @{ V = $null; S = '' }
    }
    function Get-AcpiTemp {
        $z = TC 'MSAcpi_ThermalZoneTemperature' 'root\wmi' $null | Where-Object { $_.CurrentTemperature -gt 0 } | Sort-Object CurrentTemperature -Descending | Select-Object -First 1
        if ($z) { $c = [math]::Round($z.CurrentTemperature / 10 - 273.15); if ($c -gt 0 -and $c -lt 125) { return @{ V = $c; S = 'тепловая зона ACPI (приблизительно)' } } }
        $z = TC 'Win32_PerfFormattedData_Counters_ThermalZoneInformation' $null $null | Where-Object { $_.Temperature -gt 0 } | Sort-Object Temperature -Descending | Select-Object -First 1
        if ($z) { $c = [math]::Round([double]$z.Temperature - 273.15); if ($c -gt 0 -and $c -lt 125) { return @{ V = $c; S = 'тепловая зона ACPI (приблизительно)' } } }
        return @{ V = $null; S = '' }
    }
    function Get-TempSourceText {
        foreach ($ns in 'root\LibreHardwareMonitor', 'root\OpenHardwareMonitor') {
            $s = TC 'Sensor' $ns $null | Where-Object { $_.SensorType -eq 'Temperature' }
            if ($s.Count -gt 0) { return 'датчики LibreHardwareMonitor (точные)' }
        }
        $nsmi = Join-Path $env:SystemRoot 'System32\nvidia-smi.exe'
        if (Test-Path $nsmi) { return 'видеокарта: nvidia-smi, процессор: ACPI (приблизительно)' }
        $z = TC 'MSAcpi_ThermalZoneTemperature' 'root\wmi' $null
        if ($z.Count -gt 0) { return 'тепловая зона ACPI (приблизительно)' }
        return 'датчики недоступны на этом ПК'
    }
    function Get-Nvidia {
        $nsmi = Join-Path $env:SystemRoot 'System32\nvidia-smi.exe'
        if (-not (Test-Path $nsmi)) { return $null }
        try {
            $out = @(& $nsmi --query-gpu=name,temperature.gpu,utilization.gpu,memory.used,memory.total --format=csv,noheader,nounits 2>$null)
            if ($LASTEXITCODE -ne 0 -or $out.Count -eq 0) { return $null }
            $p = ([string]$out[0]) -split ','
            if ($p.Count -lt 5) { return $null }
            return @{ Name = $p[0].Trim(); T = [int]$p[1].Trim(); U = [int]$p[2].Trim(); Mu = [double]$p[3].Trim(); Mt = [double]$p[4].Trim() }
        } catch { return $null }
    }

    # --- один раз: сведения о системе ---
    $os = TC 'Win32_OperatingSystem' $null $null | Select-Object -First 1
    $cs = TC 'Win32_ComputerSystem' $null $null | Select-Object -First 1
    $cpu = TC 'Win32_Processor' $null $null | Select-Object -First 1
    $bb = TC 'Win32_BaseBoard' $null $null | Select-Object -First 1
    $gpus = @(TC 'Win32_VideoController' $null $null | Where-Object { $_.Name -and $_.Name -notmatch 'Remote|Basic Display|Virtual|RDP|Hyper-V' })
    if ($gpus.Count -eq 0) { $gpus = @(TC 'Win32_VideoController' $null $null) }
    $gpu = $gpus | Select-Object -First 1
    $nv = Get-Nvidia
    $ramTotal = if ($cs) { [double]$cs.TotalPhysicalMemory } else { 0 }
    $mods = @(TC 'Win32_PhysicalMemory' $null $null)
    $ramText = FM $ramTotal
    if ($mods.Count -gt 0) {
        $sp = @($mods | ForEach-Object { [int]$_.Speed } | Sort-Object -Unique)
        $ramText += '  ·  модулей: ' + $mods.Count + '  ·  ' + (($sp | ForEach-Object { [string]$_ + ' МГц' }) -join '/')
    }
    $cpuName = if ($cpu) { ([string]$cpu.Name -replace '\(R\)|\(TM\)|\(r\)|\(tm\)', '' -replace '\s+', ' ').Trim() } else { 'не определён' }
    $gpuName = if ($nv) { $nv.Name } elseif ($gpu) { [string]$gpu.Name } else { 'не определена' }
    $gpuDrv = if ($gpu) { [string]$gpu.DriverVersion } else { '—' }
    $drives = @()
    foreach ($d in (TC 'Win32_DiskDrive' $null $null)) {
        $sz = [double]$d.Size
        $mt = [string]$d.MediaType
        $mdl = [string]$d.Model
        $kind = if ($mt -match 'SSD|Solid' -or $mdl -match 'SSD|NVMe|NVME|M\.2') { 'SSD' }
                elseif ($mt -match 'HDD|Fixed hard') { 'HDD' }
                else { 'диск' }
        $drives += @{ Label = ('Накопитель ' + $kind); Text = (([string]$d.Model).Trim() + '  ·  ' + (FM $sz)) }
    }
    $logical = @()
    foreach ($d in (TC 'Win32_LogicalDisk' $null 'DriveType=3')) { $logical += [string]$d.DeviceID }
    $inst = ''
    try { $inst = ([datetime]$os.InstallDate).ToString('dd.MM.yyyy') } catch { $inst = '—' }
    $sync.Sys = @{
        Os = if ($os) { ([string]$os.Caption -replace 'Майкрософт|Microsoft ', '').Trim() + ' ' + [string]$os.OSArchitecture } else { 'Windows' }
        Build = if ($os) { [string]$os.BuildNumber } else { '—' }
        Manufacturer = if ($cs) { [string]$cs.Manufacturer } else { '' }
        Model = if ($cs) { [string]$cs.Model } else { '' }
        BoardMaker = if ($bb) { [string]$bb.Manufacturer } else { '' }
        Board = if ($bb) { [string]$bb.Product } else { '' }
        PcName = if ($cs) { [string]$cs.Name } else { $env:COMPUTERNAME }
        User = $env:USERNAME
        CpuName = $cpuName; Cores = if ($cpu) { $cpu.NumberOfCores } else { '—' }; Threads = if ($cpu) { $cpu.NumberOfLogicalProcessors } else { '—' }
        GpuName = $gpuName; GpuDriver = $gpuDrv; RamText = $ramText
        DiskDrives = $drives; InstallDate = $inst; TempSrcText = (Get-TempSourceText)
        Logical = $logical
    }
    $boot = $null; try { $boot = [datetime]$os.LastBootUpTime } catch {}
    $sysDrive = $env:SystemDrive

    # --- цикл показаний ---
    $sync.Ready = $true
    # Как можно меньше тяжёлых запросов: датчики, видеокарта, сеть и частота
    # читаются раз в 3-10 секунд, загрузка процессора и диски — каждую секунду.
    # Значения из кэша отдаются каждый тик, поэтому экран обновляется плавно.
    $cache = @{ CpuClock = $null; CpuTemp = $null; CpuTempSrc = ''; GpuLoad = $null; GpuTemp = $null; GpuVram = $null
                Net = $null; RamUsed = $null; RamPct = $null; DiskAct = $null; Proc = $null }
    $cpuCounter = $null
    try {
        $cpuCounter = New-Object System.Diagnostics.PerformanceCounter 'Processor', '% Processor Time', '_Total'
        [void]$cpuCounter.NextValue()
    } catch { $cpuCounter = $null }
    $tick = 0
    while ($sync.Run) {
        $tick++
        $loopSw = [System.Diagnostics.Stopwatch]::StartNew()
        $live = @{ CpuLoad = $null; CpuClock = $cache.CpuClock; CpuTemp = $cache.CpuTemp; CpuTempSrc = $cache.CpuTempSrc
                   GpuLoad = $cache.GpuLoad; GpuTemp = $cache.GpuTemp; GpuVram = $cache.GpuVram; GpuName = $null
                   RamUsed = $cache.RamUsed; RamPct = $cache.RamPct; Drives = @(); DiskAct = $cache.DiskAct
                   Net = $cache.Net; Proc = $cache.Proc }
        # Загрузка процессора: счётчик Windows ~1 мс вместо WMI
        if ($cpuCounter) {
            try { $live.CpuLoad = [int][math]::Round($cpuCounter.NextValue()) } catch { $cpuCounter = $null }
        }
        if ($null -eq $live.CpuLoad) {
            try { $pp = TC 'Win32_PerfFormattedData_PerfOS_Processor' $null "Name='_Total'" | Select-Object -First 1; if ($pp) { $live.CpuLoad = [int]$pp.PercentProcessorTime } } catch {}
        }
        # Диски: DriveInfo дешевле WMI
        try {
            foreach ($d in [System.IO.DriveInfo]::GetDrives()) {
                if (-not $d.IsReady -or $d.DriveType -ne [System.IO.DriveType]::Fixed) { continue }
                $sz = [double]$d.TotalSize; $fr = [double]$d.TotalFreeSpace
                if ($sz -le 0) { continue }
                $live.Drives += @{ Id = $d.Name.TrimEnd('\'); Free = $fr; Size = $sz; Pct = [math]::Round(($sz - $fr) / $sz * 100); Label = [string]$d.VolumeLabel }
            }
        } catch {}
        # ОЗУ — раз в 2 секунды
        if (($tick % 2) -eq 1) {
            try {
                $m = TC 'Win32_OperatingSystem' $null $null | Select-Object -First 1
                if ($m -and [double]$m.TotalVisibleMemorySize -gt 0) {
                    $tot = [double]$m.TotalVisibleMemorySize * 1KB
                    $freemem = [double]$m.FreePhysicalMemory * 1KB
                    $cache.RamUsed = [math]::Max([double]0, $tot - $freemem)
                    $cache.RamPct = [math]::Round($cache.RamUsed / $tot * 100)
                }
            } catch { $sync.RamErr = $_.Exception.Message }
        }
        # Активность диска и число процессов — раз в 3 секунды
        if (($tick % 3) -eq 1) {
            try {
                $pd = TC 'Win32_PerfFormattedData_PerfDisk_PhysicalDisk' $null "Name='_Total'" | Select-Object -First 1
                if ($pd) { $cache.DiskAct = [int][math]::Min(100, [double]$pd.PercentDiskTime) }
            } catch {}
            try { $cache.Proc = @(Get-Process -ErrorAction SilentlyContinue).Count } catch {}
        }
        # Датчики температуры — раз в 4 секунды
        if (($tick % 4) -eq 1) {
            try { $t = Get-SensorTemp 'cpu|core'; if ($null -eq $t.V) { $t = Get-AcpiTemp }; $cache.CpuTemp = $t.V; $cache.CpuTempSrc = $t.S } catch {}
        }
        # Видеокарта и сеть — раз в 3 секунды
        if (($tick % 3) -eq 2) {
            try {
                $n = Get-Nvidia
                if ($n) { $cache.GpuLoad = $n.U; $cache.GpuTemp = $n.T; $cache.GpuVram = @($n.Mu, $n.Mt) }
                else {
                    $g = TC 'Win32_PerfFormattedData_GPUPerformanceCounters_GPUEngine' $null $null | Where-Object { $_.Name -match 'engtype_3D' } | Measure-Object -Property UtilizationPercentage -Sum
                    if ($g -and $null -ne $g.Sum) { $cache.GpuLoad = [int][math]::Min(100, [double]$g.Sum) }
                    $t = Get-SensorTemp 'gpu'; if ($null -ne $t.V) { $cache.GpuTemp = $t.V }
                }
            } catch {}
            try { $n = TC 'Win32_PerfFormattedData_Tcpip_NetworkInterface' $null $null | Where-Object { $_.Name -notmatch 'Loopback|isatap|Teredo|Tunnel' } | Measure-Object -Property BytesTotalPersec -Sum; if ($n) { $cache.Net = [double]$n.Sum } } catch {}
        }
        # Частота процессора — раз в 10 секунд (самый медленный запрос)
        if ($tick -eq 1 -or ($tick % 10) -eq 0) {
            try { $c = TC 'Win32_Processor' $null $null | Select-Object -First 1; if ($c -and $c.CurrentClockSpeed) { $cache.CpuClock = [int]$c.CurrentClockSpeed } } catch {}
        }
        # Свежие значения из кэша
        $live.CpuClock = $cache.CpuClock
        $live.CpuTemp = $cache.CpuTemp
        $live.CpuTempSrc = $cache.CpuTempSrc
        $live.GpuLoad = $cache.GpuLoad
        $live.GpuTemp = $cache.GpuTemp
        $live.GpuVram = $cache.GpuVram
        $live.Net = $cache.Net
        $live.RamUsed = $cache.RamUsed
        $live.RamPct = $cache.RamPct
        $live.DiskAct = $cache.DiskAct
        $live.Proc = $cache.Proc
        $live.Uptime = if ($boot) { ((Get-Date) - $boot) } else { $null }
        $live.Now = Get-Date
        $sync.Live = $live
        # Досыпаем остаток секунды: иначе период = «время запросов + 1 с».
        $loopSw.Stop()
        $remain = 1000 - [int]$loopSw.ElapsedMilliseconds
        if ($remain -lt 150) { $remain = 150 }
        Start-Sleep -Milliseconds $remain
    }
}

function Start-Monitor {
    if ($Global:MonPs) { return }
    $sync = [hashtable]::Synchronized(@{ Run = $true; Sys = $null; Live = $null; Ready = $false })
    $Global:MonSync = $sync
    $rs = [runspacefactory]::CreateRunspace(); $rs.Open()
    $ps = [powershell]::Create(); $ps.Runspace = $rs
    [void]$ps.AddScript($Global:MonScript).AddArgument($sync)
    $Global:MonRs = $rs; $Global:MonPs = $ps
    $Global:MonHandle = $ps.BeginInvoke()
}
function Stop-Monitor {
    if ($Global:MonSync) { try { $Global:MonSync.Run = $false } catch {} }
    if ($Global:MonPs) {
        try { $Global:MonPs.Stop() } catch {}
        try { $Global:MonPs.EndInvoke($Global:MonHandle) } catch {}
        try { $Global:MonPs.Dispose() } catch {}
    }
    if ($Global:MonRs) { try { $Global:MonRs.Close() } catch {} }
    $Global:MonPs = $null; $Global:MonRs = $null; $Global:MonHandle = $null
}
function Update-MonitorUi {
    $sync = $Global:MonSync; if (-not $sync) { return }
    $MonClock.Text = (Get-Date).ToString('HH:mm:ss')
    if ($sync.Sys -and -not $Global:MonSysBuilt) {
        try { Build-MonSystemInfo $sync.Sys } catch { Log-Nexor ('МОНИТОРИНГ: сведения о системе: ' + $_.Exception.Message) }
    }
    $L = $sync.Live; if (-not $L) { return }

    if ($null -ne $L.CpuLoad) { $MonCpuVal.Text = [string]$L.CpuLoad + '%'; Set-MonArc $MonCpuArc $L.CpuLoad } else { $MonCpuVal.Text = '—' }
    if ($null -ne $L.CpuTemp) { $MonCpuTemp.Text = 'температура ' + $L.CpuTemp + ' °C'; $MonCpuTemp.Foreground = Get-TempBrush $L.CpuTemp }
    else { $MonCpuTemp.Text = 'температура —'; $MonCpuTemp.Foreground = (Brush '#8A8F98') }
    if ($sync.Sys) { $MonCpuName.Text = $sync.Sys.CpuName; $MonCpuFreq.Text = 'ядер ' + $sync.Sys.Cores + ' · потоков ' + $sync.Sys.Threads + $(if ($L.CpuClock) { ' · ' + ('{0:N1}' -f ($L.CpuClock / 1000)) + ' ГГц' } else { '' }) }

    if ($null -ne $L.RamPct) {
        $MonRamVal.Text = [string]$L.RamPct + '%'; Set-MonBar $MonRamBar $L.RamPct
        $MonRamUsed.Text = 'занято ' + (Format-MonSize $L.RamUsed)
    } else { $MonRamVal.Text = '—' }
    if ($sync.Sys -and $MonRamSlots) { $MonRamSlots.Text = 'всего ' + (($sync.Sys.RamText -split '  ·  ')[0]) }

    if ($L.Drives.Count -gt 0) {
        if ($Global:MonDiskFills.Count -ne $L.Drives.Count) { Build-MonDiskRows $L.Drives }
        $sysD = $L.Drives | Where-Object { $_.Id -eq $env:SystemDrive } | Select-Object -First 1
        if (-not $sysD) { $sysD = $L.Drives[0] }
        $MonDiskVal.Text = [string]$sysD.Pct + '%'; Set-MonBar $MonDiskBar $sysD.Pct
        $MonDiskInfo.Text = 'свободно ' + (Format-MonSize $sysD.Free) + ' из ' + (Format-MonSize $sysD.Size) + $(if ($null -ne $L.DiskAct) { '  ·  активность ' + $L.DiskAct + '%' } else { '' })
        foreach ($d in $L.Drives) {
            $r = $Global:MonDiskFills[$d.Id]; if (-not $r) { continue }
            $r.Text.Text = $d.Id + '  ' + (Format-MonSize $d.Free) + ' свободно из ' + (Format-MonSize $d.Size) + '  (' + $d.Pct + '%)'
            Set-MonBar $r.Fill $d.Pct
        }
    } else { $MonDiskVal.Text = '—' }

    if ($null -ne $L.GpuLoad) { $MonGpuVal.Text = [string]$L.GpuLoad + '%'; Set-MonArc $MonGpuArc $L.GpuLoad } else { $MonGpuVal.Text = '—' }
    if ($null -ne $L.GpuTemp) { $MonGpuTemp.Text = 'температура ' + $L.GpuTemp + ' °C'; $MonGpuTemp.Foreground = Get-TempBrush $L.GpuTemp }
    else { $MonGpuTemp.Text = 'температура —'; $MonGpuTemp.Foreground = (Brush '#8A8F98') }
    if ($sync.Sys) { $MonGpuName.Text = $sync.Sys.GpuName }
    if ($L.GpuVram) { $MonGpuVram.Text = 'память ' + [int]$L.GpuVram[0] + ' / ' + [int]$L.GpuVram[1] + ' МБ' } else { $MonGpuVram.Text = '' }

    if ($null -ne $L.Net) { $MonNetVal.Text = Format-MonSpeed $L.Net } else { $MonNetVal.Text = '—' }
    if ($null -ne $L.Uptime) {
        $u = [timespan]$L.Uptime
        $days = [int][math]::Floor($u.TotalDays)
        $MonUptime.Text = if ($days -gt 0) { $days.ToString() + ' дн ' + $u.Hours + ' ч ' + $u.Minutes + ' мин' } else { $u.Hours.ToString() + ' ч ' + $u.Minutes + ' мин' }
    } else { $MonUptime.Text = '—' }
    if ($null -ne $L.Proc) { $MonProcesses.Text = 'процессов: ' + $L.Proc }
    $src = @(); if ($L.CpuTempSrc) { $src += 'ЦП: ' + $L.CpuTempSrc }
    $MonHint.Text = if ($src.Count -gt 0) { ($src -join '  ·  ') } else { 'температура: датчики недоступны без дополнительного ПО' }
}

$Global:MonTimer = New-Object Windows.Threading.DispatcherTimer
$Global:MonTimer.Interval = [TimeSpan]::FromMilliseconds(1000)
$Global:MonTimer.Add_Tick({ try { Update-MonitorUi } catch { Log-Nexor ('МОНИТОРИНГ: ' + $_.Exception.Message) } })

function Show-MonitorPage([bool]$on) {
    if ($on) {
        $MonitorPage.Visibility = 'Visible'
        # строка состояния главного окна лежит в той же полосе, что и подвал
        # монитора, и её текст накладывается на текст подвала — скрываем её
        $MainStatusBar.Visibility = 'Collapsed'
        Start-Monitor
        $Global:MonTimer.Start()
        Log-Nexor 'открыт экран мониторинга'
    } else {
        $Global:MonTimer.Stop()
        if (-not $Global:IsWidget) { Stop-Monitor }
        $MonitorPage.Visibility = 'Collapsed'
        $MainStatusBar.Visibility = 'Visible'
        Log-Nexor 'закрыт экран мониторинга'
    }
}
$BtnMonitor.Add_Click({ Show-MonitorPage $true })
$BtnMonBack.Add_Click({ Show-MonitorPage $false })
$win.Add_Closed({ Stop-Monitor })

# Любая необработанная ошибка интерфейса попадает в лог и показывается по-русски,
# вместо того чтобы молча закрыть окно.
$win.Dispatcher.add_UnhandledException({
    param($sender, $e)
    $ex = $e.Exception
    if ($ex -and $ex.InnerException) { $ex = $ex.InnerException }
    $text = [string]$ex.Message
    Log-Nexor 'НЕОБРАБОТАННАЯ ОШИБКА UI: ' + $ex.GetType().FullName + ': ' + $text
    try {
        [System.Windows.MessageBox]::Show('Что-то пошло не так.' + "`n`n" + $text + "`n`n" + 'Подробности записаны в ' + $Global:NexorLogPath, 'NEXOR', 'OK', 'Warning') | Out-Null
    } catch {}
    $e.Handled = $true
})

# ---- виджет в трее ----
if ($Global:ShowTray) {
    try {
        Add-Type -AssemblyName System.Windows.Forms
        Add-Type -AssemblyName System.Drawing
        $Global:NexorTray = New-Object System.Windows.Forms.NotifyIcon
        $exeIcon = Join-Path $appDir 'NEXOR.exe'
        if (Test-Path -LiteralPath $exeIcon) {
            try { $Global:NexorTray.Icon = [System.Drawing.Icon]::ExtractAssociatedIcon($exeIcon) } catch {}
        }
        if (-not $Global:NexorTray.Icon) { $Global:NexorTray.Icon = [System.Drawing.SystemIcons]::Application }
        $Global:NexorTray.Text = 'NEXOR — мониторинг'
        $Global:NexorTray.Visible = $true

        # Масштаб экрана: WPF считает в DIP, курсор — в пикселях.
        $Global:CardScale = 1.0
        try {
            $bmpTmp = New-Object System.Drawing.Bitmap 1, 1
            $gTmp = [System.Drawing.Graphics]::FromImage($bmpTmp)
            $Global:CardScale = [double]$gTmp.DpiX / 96.0
            $gTmp.Dispose(); $bmpTmp.Dispose()
        } catch {}

        function Get-NexorStartupLnk {
            return (Join-Path ([Environment]::GetFolderPath('Startup')) 'NEXOR - Мониторинг.lnk')
        }
        function Set-NexorAutostart([bool]$on) {
            $lnk = Get-NexorStartupLnk
            try {
                if ($on) {
                    $exe = Join-Path $appDir 'NEXOR.exe'
                    if (-not (Test-Path -LiteralPath $exe)) { return }
                    $wsh = New-Object -ComObject WScript.Shell
                    $sc = $wsh.CreateShortcut($lnk)
                    $sc.TargetPath = $exe
                    $sc.Arguments = '--widget'
                    $sc.WorkingDirectory = $appDir
                    $icon = Join-Path $appDir 'NEXOR.ico'
                    if (Test-Path -LiteralPath $icon) { $sc.IconLocation = $icon + ',0' }
                    $sc.Description = 'NEXOR - мониторинг в трее'
                    $sc.Save()
                    Log-Nexor 'автозапуск виджета включён'
                } elseif (Test-Path -LiteralPath $lnk) {
                    Remove-Item -LiteralPath $lnk -Force
                    Log-Nexor 'автозапуск виджета выключен'
                }
            } catch { try { Log-Nexor ('автозапуск: ' + $_.Exception.Message) } catch {} }
        }

        $trayMenu = New-Object System.Windows.Forms.ContextMenuStrip
        $trayOpen = $trayMenu.Items.Add('Открыть NEXOR')
        [void]$trayMenu.Items.Add((New-Object System.Windows.Forms.ToolStripSeparator))
        $trayAuto = New-Object System.Windows.Forms.ToolStripMenuItem
        $trayAuto.Text = 'Запускать при входе в систему'
        $trayAuto.CheckOnClick = $true
        $trayAuto.Checked = (Test-Path -LiteralPath (Get-NexorStartupLnk))
        [void]$trayMenu.Items.Add($trayAuto)
        [void]$trayMenu.Items.Add((New-Object System.Windows.Forms.ToolStripSeparator))
        $trayExit = $trayMenu.Items.Add('Выход')
        $Global:NexorTray.ContextMenuStrip = $trayMenu
        $trayMenu.Add_Opening({ try { $trayAuto.Checked = (Test-Path -LiteralPath (Get-NexorStartupLnk)) } catch {} })
        $trayAuto.Add_Click({ param($s, $e) Set-NexorAutostart ([bool]$s.Checked) })

        $Global:NexorWindow = $win
        $trayRestore = {
            try { if ($Global:WidgetCard -and $Global:WidgetCard.IsVisible) { $Global:WidgetCard.Hide() } } catch {}
            $Global:NexorWindow.ShowInTaskbar = $true
            $Global:NexorWindow.WindowState = 'Normal'
            $Global:NexorWindow.Show()
            $Global:NexorWindow.Activate()
        }
        $trayOpen.Add_Click($trayRestore)
        $Global:NexorTray.Add_DoubleClick($trayRestore)
        # Одиночный клик по иконке тоже открывает окно (раньше работал только двойной).
        $Global:NexorTray.Add_MouseClick({
            param($s, $e)
            try { if ($e.Button -eq [System.Windows.Forms.MouseButtons]::Left) { & $trayRestore } } catch {}
        })
        $trayExit.Add_Click({
            try { $Global:NexorTray.Visible = $false; $Global:NexorTray.Dispose() } catch {}
            $Global:NexorWindow.Close()
        })
        $win.Add_Closed({ try { $Global:NexorTray.Visible = $false; $Global:NexorTray.Dispose() } catch {} })

        # --- карточка показателей над иконкой ---
        $Global:CardFields = @{}
        function New-NexorWidgetCard {
            $card = New-Object Windows.Window
            $card.WindowStyle = 'None'
            $card.AllowsTransparency = $true
            $card.Background = [Windows.Media.Brushes]::Transparent
            $card.ShowInTaskbar = $false
            $card.Topmost = $true
            $card.ShowActivated = $false
            $card.Focusable = $false
            $card.SizeToContent = 'WidthAndHeight'
            $card.ResizeMode = 'NoResize'
            $outer = New-Object Windows.Controls.Border
            $outer.Background = Brush '#12141A'
            $outer.BorderBrush = Brush '#2A2F37'
            $outer.BorderThickness = '1'
            $outer.CornerRadius = '10'
            $outer.Padding = '13,11'
            $sp = New-Object Windows.Controls.StackPanel
            $title = New-Object Windows.Controls.TextBlock
            $title.Text = 'NEXOR · мониторинг'
            $title.FontSize = 10
            $title.FontWeight = [Windows.FontWeights]::SemiBold
            $title.Foreground = Brush '#9BA3AE'
            $title.Margin = '0,0,0,7'
            [void]$sp.Children.Add($title)
            $defs = @(
                @{ K = 'cpu';  L = 'Процессор' },
                @{ K = 'ram';  L = 'Память' },
                @{ K = 'gpu';  L = 'Видеокарта' },
                @{ K = 'disk'; L = 'Диск' },
                @{ K = 'net';  L = 'Сеть' }
            )
            foreach ($r in $defs) {
                $g = New-Object Windows.Controls.Grid
                $g.Margin = '0,0,0,4'
                $c1 = New-Object Windows.Controls.ColumnDefinition
                $c1.Width = New-Object Windows.GridLength -ArgumentList 92
                $c2 = New-Object Windows.Controls.ColumnDefinition
                $c2.Width = New-Object Windows.GridLength -ArgumentList 1, ([Windows.GridUnitType]::Star)
                [void]$g.ColumnDefinitions.Add($c1)
                [void]$g.ColumnDefinitions.Add($c2)
                $lb = New-Object Windows.Controls.TextBlock
                $lb.Text = $r.L; $lb.FontSize = 11; $lb.Foreground = Brush '#707682'
                $vb = New-Object Windows.Controls.TextBlock
                $vb.Text = '—'; $vb.FontSize = 11.5; $vb.Foreground = Brush '#E8EAED'
                [void]$g.Children.Add($lb)
                [void]$g.Children.Add($vb)
                [Windows.Controls.Grid]::SetColumn($vb, 1)
                [void]$sp.Children.Add($g)
                $Global:CardFields[$r.K] = $vb
            }
            $outer.Child = $sp
            $card.Content = $outer
            return $card
        }
        function Update-WidgetCard {
            $sync = $Global:MonSync
            if (-not $sync -or -not $sync.Live -or -not $Global:CardFields) { return }
            $L = $sync.Live
            $cpu = if ($null -ne $L.CpuLoad) { [string]$L.CpuLoad + '%' } else { '—' }
            if ($null -ne $L.CpuTemp) { $cpu += '  ·  ' + $L.CpuTemp + ' °C' }
            $Global:CardFields['cpu'].Text = $cpu
            $ram = if ($null -ne $L.RamPct) { [string]$L.RamPct + '%' } else { '—' }
            if ($null -ne $L.RamUsed) { $ram += '  ·  ' + (Format-MonSize $L.RamUsed) }
            $Global:CardFields['ram'].Text = $ram
            $gpu = if ($null -ne $L.GpuLoad) { [string]$L.GpuLoad + '%' } else { '—' }
            if ($null -ne $L.GpuTemp) { $gpu += '  ·  ' + $L.GpuTemp + ' °C' }
            $Global:CardFields['gpu'].Text = $gpu
            $sysD = @($L.Drives) | Where-Object { $_.Id -eq $env:SystemDrive } | Select-Object -First 1
            if ($sysD) {
                $Global:CardFields['disk'].Text = [string]$sysD.Pct + '%  ·  свободно ' + (Format-MonSize $sysD.Free)
            } else { $Global:CardFields['disk'].Text = '—' }
            if ($null -ne $L.Net) { $Global:CardFields['net'].Text = Format-MonSpeed $L.Net } else { $Global:CardFields['net'].Text = '—' }
        }
        function Show-WidgetCard {
            if (-not $Global:WidgetCard) {
                $Global:WidgetCard = New-NexorWidgetCard
                $Global:WidgetCard.Add_MouseLeftButtonDown({ & $trayRestore })
            }
            Update-WidgetCard
            if (-not $Global:WidgetCard.IsVisible) { $Global:WidgetCard.Show() }
            $Global:WidgetCard.UpdateLayout()
            $s = [double]$Global:CardScale
            if ($s -le 0) { $s = 1 }
            $p = [System.Windows.Forms.Cursor]::Position
            $w = [double]$Global:WidgetCard.ActualWidth
            if ($w -le 0) { $w = 240 }
            $h = [double]$Global:WidgetCard.ActualHeight
            if ($h -le 0) { $h = 150 }
            $left = [math]::Round($p.X / $s - $w / 2)
            $top = [math]::Round($p.Y / $s - $h - 14)
            if ($left -lt 4) { $left = 4 }
            if ($top -lt 4) { $top = 4 }
            $Global:WidgetCard.Left = $left
            $Global:WidgetCard.Top = $top
        }
        # Наведение на иконку показывает карточку (раньше была только подсказка).
        $Global:NexorTray.Add_MouseMove({
            try { if (-not $Global:WidgetCard -or -not $Global:WidgetCard.IsVisible) { Show-WidgetCard } } catch {}
        })

        try { Start-Monitor } catch {}
        $Global:WidgetTimer = New-Object Windows.Threading.DispatcherTimer
        $Global:WidgetTimer.Interval = [TimeSpan]::FromMilliseconds(1500)
        $Global:WidgetTimer.Add_Tick({
            try {
                if (-not $Global:MonPs) { Start-Monitor }
                $live = $Global:MonSync.Live
                if ($live) {
                    $tip = 'NEXOR'
                    if ($null -ne $live.CpuLoad) { $tip += '  CPU ' + $live.CpuLoad + '%' }
                    if ($null -ne $live.CpuTemp) { $tip += ' ' + $live.CpuTemp + '°C' }
                    if ($null -ne $live.RamPct) { $tip += '  RAM ' + $live.RamPct + '%' }
                    if ($tip.Length -gt 63) { $tip = $tip.Substring(0, 63) }
                    $Global:NexorTray.Text = $tip
                }
                $card = $Global:WidgetCard
                if ($card -and $card.IsVisible) {
                    $s = [double]$Global:CardScale
                    if ($s -le 0) { $s = 1 }
                    $p = [System.Windows.Forms.Cursor]::Position
                    $cx = $p.X / $s
                    $cy = $p.Y / $s
                    # Запас в 80 DIP: иконка стоит сразу под карточкой, и курсор
                    # на ней не должен считаться «ушёл».
                    $pad = 80
                    $inside = ($cx -ge ($card.Left - $pad) -and $cx -le ($card.Left + $card.ActualWidth + $pad) -and
                               $cy -ge ($card.Top - $pad) -and $cy -le ($card.Top + $card.ActualHeight + $pad))
                    if ($inside) { Update-WidgetCard } else { $card.Hide() }
                }
            } catch {}
        })
        $Global:WidgetTimer.Start()

        if ($Global:IsWidget) {
            $win.ShowInTaskbar = $false
            $win.WindowState = 'Minimized'
        }
    } catch {
        try { Log-Nexor ('Виджет: ' + $_.Exception.Message) } catch {}
        # Если трей не удалось создать, не оставляем процесс без окна.
        if ($Global:IsWidget) {
            $win.ShowInTaskbar = $true
            $win.WindowState = 'Normal'
        }
    }
}

# Тихая проверка обновлений один раз при запуске окна (если адрес задан).
if (-not $Global:IsWidget) {
    $Global:UpdateTimer = New-Object Windows.Threading.DispatcherTimer
    $Global:UpdateTimer.Interval = [TimeSpan]::FromSeconds(4)
    $Global:UpdateTimer.Add_Tick({
        $Global:UpdateTimer.Stop()
        try {
            $v = Find-NexorUpdate
            if ($v) { $TxtStatus.Text = 'Доступна версия ' + $v + ' — «Настройки» → «Проверить обновления»' }
        } catch {}
    })
    $Global:UpdateTimer.Start()
}

# В обработчиках интерфейса не превращаем каждую незначительную ошибку
# в модальное окно: критичные операции сами используют -ErrorAction Stop.
$ErrorActionPreference = 'Continue'

try { Update-LifetimeStats } catch {}

# Первый запуск: короткий онбординг (у виджета — не показываем).
if (-not $Global:IsWidget -and -not $Global:AutoScan -and -not (Test-Path -LiteralPath (Get-NexorOnboardedPath))) {
    try { Show-NexorOnboarding } catch {}
}

if ($Global:AutoScan) { try { $win.WindowState = 'Minimized'; $win.ShowInTaskbar = $false } catch {} }

if ($Global:AutoScan) {
    $Global:AutoTimer = New-Object Windows.Threading.DispatcherTimer
    $Global:AutoTimer.Interval = [TimeSpan]::FromSeconds(2)
    $Global:AutoTimer.Add_Tick({ $Global:AutoTimer.Stop(); Start-Scan 'All' })
    $Global:AutoTimer.Start()
}

$script:res = @()
$script:pick = ''
$tm = New-Object Windows.Threading.DispatcherTimer
$tm.Interval = [TimeSpan]::FromMilliseconds(900)
$tm.Add_Tick({
    $tm.Stop()
    try {
        $opens = @([System.Windows.Application]::Current.Windows) | Where-Object { $_ -is [System.Windows.Window] -and $_.IsVisible }
        foreach ($w2 in $opens) {
            $btn = $w2.FindName('BtnGo')
            if ($btn) { $btn.RaiseEvent((New-Object System.Windows.RoutedEventArgs([System.Windows.Controls.Button]::ClickEvent))) }
        }
        $script:res += 'windows=' + $opens.Count
    } catch { $script:res += 'ERR ' + $_.Exception.Message }
})
$tm.Start()
$script:pick = Show-DrivePicker
$script:res += 'pick=[' + $script:pick + ']'
[IO.File]::WriteAllLines('D:\DSH-Reports\tmp-ui5.txt', $script:res)
$win.Close()
