from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import QThread, Signal
from PySide6.QtWidgets import (
    QApplication,
    QFileDialog,
    QHBoxLayout,
    QCheckBox,
    QComboBox,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMessageBox,
    QPushButton,
    QTabWidget,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from .emulator import (
    ARCHITECTURES,
    EmulatorConfig,
    install_qemu,
    launch_qemu,
)
from .parser import (
    decrypt_payload,
    extract_update,
    extract_rpcu_modules,
    extract_until_filesystem,
    inspect,
    inspection_json,
    scan_embedded,
)


class QemuInstallThread(QThread):
    install_finished = Signal(bool, str)

    def run(self) -> None:
        try:
            output = install_qemu()
            self.install_finished.emit(True, output)
        except Exception as error:
            self.install_finished.emit(False, str(error))


class MainWindow(QMainWindow):
    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle("Universal Firmware Explorer")
        self.resize(980, 680)

        root = QWidget()
        layout = QVBoxLayout(root)

        file_row = QHBoxLayout()
        self.file_edit = QLineEdit()
        self.file_edit.setPlaceholderText("Choose any firmware/update file...")
        choose_button = QPushButton("Choose...")
        inspect_button = QPushButton("Inspect")
        extract_button = QPushButton("Extract update")
        modules_button = QPushButton("Extract modules")
        embedded_button = QPushButton("Scan embedded")
        choose_button.clicked.connect(self.choose_file)
        inspect_button.clicked.connect(self.inspect_file)
        extract_button.clicked.connect(self.extract_file)
        modules_button.clicked.connect(self.extract_modules)
        embedded_button.clicked.connect(self.scan_embedded)
        file_row.addWidget(QLabel("Firmware file"))
        file_row.addWidget(self.file_edit)
        file_row.addWidget(choose_button)
        file_row.addWidget(inspect_button)
        file_row.addWidget(extract_button)
        file_row.addWidget(modules_button)
        file_row.addWidget(embedded_button)
        layout.addLayout(file_row)

        decrypt_row = QHBoxLayout()
        self.key_edit = QLineEdit()
        self.key_edit.setPlaceholderText("AES-128 key (32 hex characters)")
        self.key_edit.setMaxLength(32)
        self.iv_edit = QLineEdit()
        self.iv_edit.setPlaceholderText("IV (32 hex characters; blank = zero IV)")
        self.iv_edit.setMaxLength(32)
        self.pkcs7_check = QCheckBox("Remove PKCS#7 padding")
        decrypt_button = QPushButton("Decrypt payload.bin")
        decrypt_button.clicked.connect(self.decrypt_file)
        decrypt_row.addWidget(QLabel("Key"))
        decrypt_row.addWidget(self.key_edit)
        decrypt_row.addWidget(QLabel("IV"))
        decrypt_row.addWidget(self.iv_edit)
        decrypt_row.addWidget(self.pkcs7_check)
        decrypt_row.addWidget(decrypt_button)
        layout.addLayout(decrypt_row)

        filesystem_row = QHBoxLayout()
        filesystem_button = QPushButton("Extract until filesystem")
        filesystem_button.clicked.connect(self.extract_until_filesystem)
        filesystem_row.addWidget(QLabel("Decrypted module or gzip"))
        filesystem_row.addWidget(filesystem_button)
        layout.addLayout(filesystem_row)

        emulator_row = QHBoxLayout()
        self.architecture_combo = QComboBox()
        self.architecture_combo.addItems(sorted(ARCHITECTURES))
        self.machine_edit = QLineEdit()
        self.machine_edit.setPlaceholderText("Machine (blank = default)")
        self.memory_edit = QLineEdit("1024")
        self.memory_edit.setMaxLength(8)
        self.kernel_edit = QLineEdit()
        self.kernel_edit.setPlaceholderText("Optional kernel image")
        self.append_edit = QLineEdit()
        self.append_edit.setPlaceholderText("Optional kernel arguments")
        choose_kernel_button = QPushButton("Choose kernel")
        choose_kernel_button.clicked.connect(self.choose_kernel)
        install_button = QPushButton("Install QEMU")
        install_button.clicked.connect(self.install_qemu)
        emulate_button = QPushButton("Emulate image")
        emulate_button.clicked.connect(self.emulate_image)
        emulator_row.addWidget(QLabel("Architecture"))
        emulator_row.addWidget(self.architecture_combo)
        emulator_row.addWidget(QLabel("Machine"))
        emulator_row.addWidget(self.machine_edit)
        emulator_row.addWidget(QLabel("Memory MB"))
        emulator_row.addWidget(self.memory_edit)
        emulator_row.addWidget(choose_kernel_button)
        emulator_row.addWidget(self.kernel_edit)
        emulator_row.addWidget(self.append_edit)
        emulator_row.addWidget(install_button)
        emulator_row.addWidget(emulate_button)
        layout.addLayout(emulator_row)

        tabs = QTabWidget()
        self.inspection_output = QTextEdit()
        self.inspection_output.setReadOnly(True)
        self.emulator_output = QTextEdit()
        self.emulator_output.setReadOnly(True)
        self.emulator_output.setPlainText(
            "QEMU emulator ready.\n\n"
            "Choose a decrypted firmware or filesystem image, select its "
            "architecture, and click Emulate image. Generic CPU emulation "
            "does not automatically reproduce vehicle-specific hardware."
        )
        tabs.addTab(self.inspection_output, "Inspection")
        tabs.addTab(self.emulator_output, "Emulator")
        layout.addWidget(tabs)
        self.setCentralWidget(root)

    def choose_file(self) -> None:
        filename, _ = QFileDialog.getOpenFileName(
            self,
            "Choose KWI firmware",
            "",
            "All files (*.*)",
        )
        if filename:
            self.file_edit.setText(filename)

    def inspect_file(self) -> None:
        try:
            inspection = inspect(Path(self.file_edit.text()))
            self.inspection_output.setPlainText(inspection_json(inspection))
        except Exception as error:
            self.show_error("Inspection failed", str(error))

    def extract_file(self) -> None:
        source = Path(self.file_edit.text())
        destination = QFileDialog.getExistingDirectory(
            self, "Choose extraction directory", ""
        )
        if not destination:
            return
        try:
            output, count = extract_update(source, Path(destination))
            QMessageBox.information(
                self,
                "Extraction complete",
                f"Extracted {count} entries to:\n{output}",
            )
        except Exception as error:
            self.show_error("Extraction failed", str(error))

    def decrypt_file(self) -> None:
        source_name, _ = QFileDialog.getOpenFileName(
            self,
            "Choose encrypted payload",
            "",
            "Binary payload (*.bin);;All files (*.*)",
        )
        if not source_name:
            return

        destination_name, _ = QFileDialog.getSaveFileName(
            self,
            "Save decrypted payload",
            "payload.decrypted.bin",
            "Binary payload (*.bin);;All files (*.*)",
        )
        if not destination_name:
            return

        try:
            written = decrypt_payload(
                Path(source_name),
                Path(destination_name),
                self.key_edit.text().strip(),
                self.iv_edit.text().strip(),
                remove_pkcs7_padding=self.pkcs7_check.isChecked(),
            )
            QMessageBox.information(
                self,
                "Decryption complete",
                f"Decrypted {written:,} bytes to:\n{destination_name}",
            )
        except Exception as error:
            self.show_error("Decryption failed", str(error))

    def extract_modules(self) -> None:
        source = Path(self.file_edit.text())
        destination = QFileDialog.getExistingDirectory(
            self, "Choose module extraction directory", ""
        )
        if not destination:
            return
        try:
            output, count = extract_rpcu_modules(source, Path(destination))
            QMessageBox.information(
                self,
                "Module extraction complete",
                f"Carved {count} modules to:\n{output}",
            )
        except Exception as error:
            self.show_error("Module extraction failed", str(error))

    def scan_embedded(self) -> None:
        source = Path(self.file_edit.text())
        destination = QFileDialog.getExistingDirectory(
            self, "Choose embedded-container scan directory", ""
        )
        if not destination:
            return
        try:
            output, count = scan_embedded(source, Path(destination))
            QMessageBox.information(
                self,
                "Embedded scan complete",
                f"Extracted {count} embedded entries to:\n{output}",
            )
        except Exception as error:
            self.show_error("Embedded scan failed", str(error))

    def extract_until_filesystem(self) -> None:
        source_name, _ = QFileDialog.getOpenFileName(
            self,
            "Choose decrypted module or gzip",
            "",
            "Binary payload (*.bin *.gz);;All files (*.*)",
        )
        if not source_name:
            return
        destination = QFileDialog.getExistingDirectory(
            self, "Choose filesystem extraction directory", ""
        )
        if not destination:
            return
        try:
            match, prefix, filesystem = extract_until_filesystem(
                Path(source_name), Path(destination)
            )
            QMessageBox.information(
                self,
                "Filesystem boundary found",
                f"{match.kind} filesystem starts at 0x{match.filesystem_start:x}\n"
                f"Prefix: {prefix}\nFilesystem: {filesystem}",
            )
        except Exception as error:
            self.show_error("Filesystem extraction failed", str(error))

    def choose_kernel(self) -> None:
        filename, _ = QFileDialog.getOpenFileName(
            self,
            "Choose kernel image",
            "",
            "Kernel images (*.bin *.elf *.img);;All files (*.*)",
        )
        if filename:
            self.kernel_edit.setText(filename)

    def emulate_image(self) -> None:
        image_name, _ = QFileDialog.getOpenFileName(
            self,
            "Choose decrypted firmware or filesystem image",
            "",
            "Firmware images (*.bin *.img *.raw *.elf);;All files (*.*)",
        )
        if not image_name:
            return

        try:
            memory_mb = int(self.memory_edit.text())
            config = EmulatorConfig(
                architecture=self.architecture_combo.currentText(),
                image=Path(image_name),
                machine=self.machine_edit.text().strip(),
                memory_mb=memory_mb,
                kernel=(
                    Path(self.kernel_edit.text())
                    if self.kernel_edit.text().strip()
                    else None
                ),
                append=self.append_edit.text().strip(),
            )
            log_path = Path(image_name).with_suffix(".qemu.log")
            process = launch_qemu(config, log_path)
            self.emulator_process = process
            self.emulator_output.setPlainText(
                f"QEMU launched (PID {process.pid}).\n"
                f"Image: {image_name}\n"
                f"Architecture: {config.architecture}\n"
                f"Log: {log_path}\n\n"
                "This is a generic QEMU launch. Hardware-specific peripherals "
                "and device trees may still be required."
            )
        except Exception as error:
            self.show_error("QEMU launch failed", str(error))

    def install_qemu(self) -> None:
        if (
            hasattr(self, "install_thread")
            and self.install_thread.isRunning()
        ):
            QMessageBox.information(
                self,
                "QEMU installation",
                "QEMU installation is already running.",
            )
            return

        self.install_thread = QemuInstallThread()
        self.install_thread.install_finished.connect(
            self.qemu_install_finished
        )
        self.install_thread.start()
        self.emulator_output.append(
            "\nInstalling QEMU with the detected official package manager..."
        )

    def qemu_install_finished(self, success: bool, message: str) -> None:
        if success:
            self.emulator_output.append(
                "\nQEMU installation completed.\n" + message
            )
            QMessageBox.information(
                self,
                "QEMU installed",
                "QEMU installation completed.",
            )
        else:
            self.emulator_output.append(
                "\nQEMU installation failed.\n" + message
            )
            self.show_error("QEMU installation failed", message)

    def show_error(self, title: str, message: str) -> None:
        QMessageBox.critical(self, title, message)


def run() -> int:
    app = QApplication([])
    app.setApplicationName("Universal Firmware Explorer")
    window = MainWindow()
    window.show()
    return app.exec()
