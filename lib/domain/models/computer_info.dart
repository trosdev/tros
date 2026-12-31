typedef _Row = Map<String, String>;
typedef PartLine = (String, String);

class ComputerPart {
  const ComputerPart(this.id, this.title, this.summary, this.lines);
  final String id, title, summary;
  final List<PartLine> lines;
}

extension on _Row {
  int? numOf(String key, {int max = 0x7fffffffffffffff, bool zero = false}) {
    final n = int.tryParse(this[key] ?? '');
    return n == null || n < (zero ? 0 : 1) || n > max ? null : n;
  }
}

/// Data is separate from HWID, preferences, crash reports and subscriptions.
/// Only specific fields are formatted, and only summaries are copied.
class ComputerInfo {
  ComputerInfo._(this._rows);
  final Map<String, List<_Row>> _rows;
  List<_Row> _all(String group) => _rows[group] ?? const [];
  _Row _one(String group) => _all(group).firstOrNull ?? const {};
  static final _private = RegExp(
    r'(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}|[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}|[\\/@]|://|[\x00-\x1f\u202a-\u202e\u2066-\u2069]',
    caseSensitive: false,
  );
  static final _placeholder = RegExp(
    r'^(unknown|not (available|specified|applicable)|undefined|default string|none|system (product name|version|manufacturer)|to be filled by o\.e\.m\.?|0{4,}|f{6,})$',
    caseSensitive: false,
  );
  factory ComputerInfo.parse(String text) {
    final groups = <String, List<_Row>>{};
    for (final line in text.split('\n')) {
      if (line.isEmpty || line.length > 8192) continue;
      final fields = line.split('\t');
      final row = <String, String>{};
      for (final field in fields.skip(1)) {
        final split = field.indexOf('=');
        if (split <= 0 || split > 48) continue;
        final key = field.substring(0, split);
        final s = field.substring(split + 1).trim();
        if (s.isEmpty ||
            s.length > 256 ||
            _placeholder.hasMatch(s) ||
            _private.hasMatch(s) ||
            s.contains('\uFFFD')) {
          continue;
        }
        row[key] = s.replaceAll(RegExp(' +'), ' ');
      }
      if (row.isNotEmpty) (groups[fields.first] ??= []).add(row);
    }
    return ComputerInfo._(groups);
  }

  String copyText(bool en) => parts(en)
      .where(
        (p) => p.summary.isNotEmpty && p.id != 'audio' && p.id != 'battery',
      )
      .map((p) => '${p.title} · ${p.summary}')
      .join('\n');

  final _localized = <bool, List<ComputerPart>>{};
  List<ComputerPart> parts(bool en) =>
      _localized.putIfAbsent(en, () => List.unmodifiable(_format(en)));

  List<ComputerPart> _format(bool en) {
    String t(String ru, String english) => en ? english : ru;
    String countLabel(
      int n,
      String one,
      String few,
      String many,
      String english,
    ) {
      if (en) return '$n $english${n == 1 ? '' : 's'}';
      final word = n % 100 >= 11 && n % 100 <= 14
          ? many
          : switch (n % 10) {
              1 => one,
              2 || 3 || 4 => few,
              _ => many,
            };
      return '$n $word';
    }

    String joined(Iterable<String?> ss, [String sep = ' · ']) =>
        ss.whereType<String>().where((s) => s.isNotEmpty).join(sep);
    String? unit(num? n, String u) => n == null ? null : '$n $u';
    String? yn(String? s) => s == '1'
        ? t('Да', 'Yes')
        : s == '0'
        ? t('Нет', 'No')
        : null;
    String? date(String? s) => s != null && RegExp(r'^\d{8}').hasMatch(s)
        ? '${s.substring(0, 4)}-${s.substring(4, 6)}-${s.substring(6, 8)}'
        : null;
    String size(int? n, {bool disk = false}) {
      if (n == null || n < 0) return '';
      final step = disk ? 1000 : 1024;
      var v = n.toDouble();
      var i = 0;
      while (v >= step && i < 4) {
        i++;
        v /= step;
      }
      final suffix = en
          ? ['B', 'KB', 'MB', 'GB', 'TB']
          : ['Б', 'КБ', 'МБ', 'ГБ', 'ТБ'];
      return '${v.toStringAsFixed(v.roundToDouble() == v || v >= 100 ? 0 : 1).replaceFirst(RegExp(r'\.0$'), '')} ${suffix[i]}';
    }

    final result = <ComputerPart>[];
    var lines = <PartLine>[];
    void add(String ru, String english, String? value) {
      if (value != null && value.isNotEmpty) lines.add((t(ru, english), value));
    }

    void part(String id, String ru, String english, String summary) {
      result.add(
        ComputerPart(id, t(ru, english), summary, List.unmodifiable(lines)),
      );
      lines = [];
    }

    void slot(_Row d) {
      add('Разъём', 'Slot', d['Slot']);
      add('Адрес PCI', 'PCI address', d['PCI']);
    }

    final mhz = t('МГц', 'MHz');
    final mbps = t('Мбит/с', 'Mbps');
    final machine = _one('computer');
    for (final d in _all('cpu')) {
      add('Процессор', 'Processor', d['Name']);
      add('Производитель', 'Vendor', d['Manufacturer']);
      add(
        'Архитектура',
        'Architecture',
        const {
          '0': 'x86',
          '5': 'ARM',
          '9': 'x64',
          '12': 'ARM64',
        }[d['Architecture']],
      );
      add('Физические ядра', 'Physical cores', d['NumberOfCores']);
      add(
        'Логические процессоры',
        'Logical processors',
        d['NumberOfLogicalProcessors'],
      );
      add(
        'Макс. частота по Windows',
        'Max clock reported by Windows',
        unit(d.numOf('MaxClockSpeed'), mhz),
      );
      add('Сокет', 'Socket', d['SocketDesignation']);
      add(
        'Аппаратная виртуализация',
        'VM extensions',
        machine['HypervisorPresent'] == '1'
            ? t('Гипервизор активен', 'Hypervisor active')
            : yn(d['VMMonitorModeExtensions']),
      );
      if (machine['HypervisorPresent'] != '1') {
        add(
          'Включена в UEFI',
          'Enabled in firmware',
          yn(d['VirtualizationFirmwareEnabled']),
        );
      }
    }
    final topology = _one('topology');
    add('Производительные ядра', 'Performance cores', topology['Fast']);
    add('Энергоэффективные ядра', 'Efficiency cores', topology['Efficient']);
    for (final k in ['L1', 'L2', 'L3']) {
      add('Кэш $k', '$k cache', size(topology.numOf(k)));
    }
    part(
      'cpu',
      'Процессор',
      'Processor',
      joined(_all('cpu').map((d) => d['Name'])),
    );

    final video = [..._all('video')];
    final dxgi = _all('dxgi');
    final gpus = <String>[];
    for (final d in dxgi) {
      bool match(_Row other) =>
          d['Product'] != null && other['Product'] == d['Product'];
      final matches = video.where(match).toList();
      final extra = matches.length == 1 && dxgi.where(match).length == 1
          ? matches.first
          : null;
      if (extra != null) video.remove(extra);
      final vram = size(d.numOf('Video'));
      if (d['Software'] != '1') gpus.add(joined([d['Name'], vram]));
      add('Адаптер', 'Adapter', d['Name']);
      add(
        'Тип',
        'Type',
        d['Software'] == '1'
            ? t('Программный', 'Software')
            : t('Аппаратный', 'Hardware'),
      );
      add('Видеопамять', 'Dedicated VRAM', vram);
      add('Общая память', 'Shared memory', size(d.numOf('Shared')));
      if (extra != null) {
        add('Производитель', 'Vendor', extra['AdapterCompatibility']);
        add(
          'Драйвер',
          'Driver',
          joined([extra['DriverVersion'], date(extra['DriverDate'])]),
        );
        slot(extra);
      }
    }
    for (final d in video) {
      if (!dxgi.any((a) => a['Name'] == d['Name'])) gpus.add(d['Name'] ?? '');
      add('Адаптер Windows', 'Windows adapter', d['Name']);
      add('Производитель', 'Vendor', d['AdapterCompatibility']);
      add(
        'Драйвер',
        'Driver',
        joined([d['DriverVersion'], date(d['DriverDate'])]),
      );
      slot(d);
    }
    part('gpu', 'Видеокарты', 'Graphics', joined(gpus));
    final board = _one('board'), bios = _one('bios');
    add('Производитель', 'Vendor', board['Manufacturer']);
    add('Модель', 'Model', board['Product']);
    add('Ревизия', 'Revision', board['Version']);
    add(
      'BIOS',
      'BIOS',
      joined([
        bios['Manufacturer'],
        bios['SMBIOSBIOSVersion'],
        date(bios['ReleaseDate']),
      ]),
    );
    for (final d in _all('slot').isEmpty ? _all('systemSlot') : _all('slot')) {
      final usage = d['Usage'] ?? d['CurrentUsage'];
      add(
        'Слот',
        'Slot',
        joined([
          d['Slot'] ?? d['SlotDesignation'],
          if (usage == '3') t('Свободен', 'Free'),
          if (usage == '4') t('Занят', 'In use'),
        ]),
      );
    }
    part(
      'board',
      'Материнская плата',
      'Motherboard',
      joined([board['Manufacturer'], board['Product']], ' '),
    );

    final modules = _all('ram');
    final arrays = _all('array');
    final count = arrays.fold(
      0,
      (n, d) => n + (d.numOf('MemoryDevices', max: 1024) ?? 0),
    );
    final total = modules.fold(0, (n, d) => n + (d.numOf('Capacity') ?? 0));
    final capacity = modules.every((d) => d.numOf('Capacity') != null)
        ? size(total)
        : '';
    add('Общий объём', 'Total', capacity);
    if (modules.isNotEmpty) {
      add(
        'Занято слотов',
        'Slots used',
        count >= modules.length
            ? '${modules.length} / $count'
            : '${modules.length}',
      );
    }
    if (arrays.any((a) => ['5', '6'].contains(a['MemoryErrorCorrection']))) {
      add('ECC', 'ECC', t('Подтверждена прошивкой', 'Reported by firmware'));
    }
    final memoryTypes = <String>{}, rates = <String>{};
    for (final d in modules) {
      final type = const {
        '20': 'DDR',
        '21': 'DDR2',
        '24': 'DDR3',
        '26': 'DDR4',
        '29': 'LPDDR3',
        '30': 'LPDDR4',
        '34': 'DDR5',
        '35': 'LPDDR5',
      }[d['SMBIOSMemoryType']];
      final rate = unit(d.numOf('ConfiguredClockSpeed', max: 100000), 'MT/s');
      if (type != null) memoryTypes.add(type);
      if (rate != null) rates.add(rate);
      final name =
          d['DeviceLocator'] ?? d['BankLabel'] ?? t('Модуль', 'Module');
      add(
        name,
        name,
        joined([
          d['Manufacturer'],
          size(d.numOf('Capacity')),
          type,
          d['PartNumber'],
        ]),
      );
      add(
        'Форм-фактор',
        'Form factor',
        const {
          '8': 'DIMM',
          '12': 'SO-DIMM',
          '21': 'BGA',
          '22': 'FPBGA',
        }[d['FormFactor']],
      );
      add('Заявлено', 'Rated', unit(d.numOf('Speed', max: 100000), 'MT/s'));
      add('Настроено', 'Configured', rate);
      add(
        'Напряжение',
        'Voltage',
        unit(d.numOf('ConfiguredVoltage', max: 5000), t('мВ', 'mV')),
      );
      if (d.numOf('TotalWidth') != null &&
          d.numOf('DataWidth') != null &&
          d['TotalWidth'] != d['DataWidth']) {
        add(
          'Ширина данных / полная',
          'Data / total width',
          '${d['DataWidth']} / ${d['TotalWidth']} bit',
        );
      }
    }
    if (modules.isNotEmpty && _all('empty').length == count - modules.length) {
      for (final d in _all('empty')) {
        final name = d['Slot'];
        if (name != null && !modules.any((m) => m['DeviceLocator'] == name)) {
          add(name, name, t('Свободен', 'Free'));
        }
      }
    }
    part(
      'ram',
      'Оперативная память',
      'Memory',
      joined([
        capacity,
        ...memoryTypes,
        ...rates,
        if (modules.isNotEmpty)
          countLabel(modules.length, 'модуль', 'модуля', 'модулей', 'module'),
      ]),
    );

    final disks = _all('disk');
    final drives = _all('drive');
    final units = disks.isEmpty ? drives : disks;
    var diskBytes = 0;
    for (final d in units) {
      final number = d['Number'] ?? d['Index'];
      final hardware = number == null
          ? null
          : drives.where((e) => e['Index'] == number).firstOrNull;
      final bus =
          const {
            '1': 'SCSI',
            '3': 'ATA',
            '7': 'USB',
            '8': 'RAID',
            '11': 'SATA',
            '12': 'SD',
            '13': 'MMC',
            '17': 'NVMe',
            '18': 'SCM',
            '19': 'UFS',
          }[d['BusType']] ??
          d['InterfaceType'];
      final media = const {'3': 'HDD', '4': 'SSD', '5': 'SCM'}[d['MediaType']];
      final bytes = d.numOf('Size');
      diskBytes += bytes ?? 0;
      add(
        'Накопитель',
        'Drive',
        joined([
          d['Model'] ?? d['FriendlyName'],
          media,
          size(bytes, disk: true),
        ]),
      );
      add('Производитель', 'Vendor', d['Manufacturer']);
      add('Интерфейс', 'Interface', bus);
      add(
        'Прошивка',
        'Firmware',
        d['FirmwareVersion'] ?? d['FirmwareRevision'],
      );
      add(
        'Состояние',
        'Health',
        {
          '0': t('Исправен', 'Healthy'),
          '1': t('Внимание', 'Warning'),
          '2': t('Ошибка', 'Unhealthy'),
        }[d['HealthStatus']],
      );
      if (bus == 'NVMe' && hardware != null) {
        slot(hardware);
      } else {
        add('Разъём', 'Slot', d['Slot']);
      }
      final id = d.numOf('DeviceId', zero: true);
      if (id != null &&
          disks.where((d) => d.numOf('DeviceId', zero: true) == id).length ==
              1) {
        final h = _all('health')
            .where((e) => e.numOf('DeviceId', zero: true) == id)
            .toList();
        if (h.length == 1) {
          add(
            'Температура',
            'Temperature',
            unit(h.first.numOf('Temperature', max: 150), '°C'),
          );
          add(
            'Наработка',
            'Power on',
            unit(
              h.first.numOf('PowerOnHours', zero: true, max: 1000000),
              t('ч', 'h'),
            ),
          );
          add(
            'Износ',
            'Wear',
            unit(h.first.numOf('Wear', zero: true, max: 100), '%'),
          );
        }
      }
      if (number != null) {
        for (final v in _all('volume').where((v) => v['Number'] == number)) {
          final vol = v.numOf('Size'), free = v.numOf('Free', zero: true);
          final letter = v['Drive'];
          if (letter != null && vol != null && free != null && free <= vol) {
            add(
              letter,
              letter,
              joined([
                '${t('Занято', 'Used')} ${size(vol - free, disk: true)}',
                '${t('Свободно', 'Free')} ${size(free, disk: true)}',
              ]),
            );
          }
        }
      }
    }
    part(
      'storage',
      'Накопители',
      'Drives',
      units.isEmpty
          ? ''
          : joined([
              countLabel(
                units.length,
                'накопитель',
                'накопителя',
                'накопителей',
                'drive',
              ),
              if (units.every((d) => d.numOf('Size') != null))
                size(diskBytes, disk: true),
            ]),
    );

    final adapters = _all('adapter');
    for (final d in adapters) {
      final nic = _all('nic')
          .where((n) => n['InterfaceIndex'] == d['Index'])
          .firstOrNull;
      add('Адаптер', 'Adapter', d['Name']);
      add(
        'Тип',
        'Type',
        const {
          '6': 'Ethernet',
          '71': 'Wi-Fi',
          '243': 'WWAN',
          '244': 'WWAN',
        }[d['Kind']],
      );
      add('MTU', 'MTU', d['MTU']);
      for (final k in ['Rx', 'Tx']) {
        final speed = d.numOf(k);
        if (speed != null) add(k, k, unit((speed / 1e6).round(), mbps));
      }
      if (nic != null) {
        add('Драйвер', 'Driver', nic['DriverVersion']);
        slot(nic);
      }
    }
    final active = adapters.where((a) => a['Rx'] != null);
    part(
      'net',
      'Сетевые адаптеры',
      'Network adapters',
      joined((active.isEmpty ? adapters : active).map((a) => a['Name'])),
    );

    final displays = <String>[];
    for (final d in _all('display')) {
      final mode = joined([
        if (d['Width'] != null && d['Height'] != null)
          '${d['Width']} × ${d['Height']}',
        unit(d.numOf('Hz'), t('Гц', 'Hz')),
      ]);
      add('Монитор', 'Display', d['Name']);
      add('Режим', 'Mode', mode);
      displays.add(mode.isEmpty ? d['Name'] ?? '' : mode);
    }
    part('display', 'Мониторы', 'Displays', joined(displays));
    final supplies = <String>[];
    for (final d in _all('psu')) {
      final name = joined([
        d['Manufacturer'],
        d['Model'],
        unit(d.numOf('Watts', max: 32767), t('Вт', 'W')),
      ]);
      supplies.add(name);
      add('Блок питания', 'Power supply', name);
      add('Ревизия', 'Revision', d['Revision']);
      add(
        'Тип',
        'Type',
        {
          '3': t('Линейный', 'Linear'),
          '4': t('Импульсный', 'Switching'),
          '5': t('Батарея', 'Battery'),
          '6': t('ИБП', 'UPS'),
          '7': t('Преобразователь', 'Converter'),
          '8': t('Регулятор', 'Regulator'),
        }[d['PowerType']],
      );
      add(
        'Состояние',
        'Status',
        {
          '3': t('Исправен', 'OK'),
          '4': t('Предупреждение', 'Warning'),
          '5': t('Критическое', 'Critical'),
        }[d['PowerStatus']],
      );
    }
    part('psu', 'Блок питания', 'Power supply', joined(supplies));
    final os = _one('os');
    add('Редакция', 'Edition', os['Caption']);
    add('Версия', 'Version', os['Version']);
    add('Сборка', 'Build', os['BuildNumber']);
    add('Архитектура', 'Architecture', os['OSArchitecture']);
    part(
      'os',
      'Операционная система',
      'Operating system',
      joined([os['Caption'], os['OSArchitecture']]),
    );
    final body = _one('case');
    final type = {
      '3': t('Настольный', 'Desktop'),
      '4': t('Низкопрофильный', 'Low profile'),
      '6': 'Mini Tower',
      '7': 'Tower',
      '8': t('Портативный', 'Portable'),
      '9': t('Ноутбук', 'Laptop'),
      '10': t('Ноутбук', 'Notebook'),
      '13': t('Моноблок', 'All-in-one'),
      '14': t('Ноутбук', 'Subnotebook'),
      '23': t('Стойка', 'Rack mount'),
      '30': t('Планшет', 'Tablet'),
      '31': t('Трансформер', 'Convertible'),
      '35': 'Mini PC',
    }[_one('chassis')['Type']];
    add(
      'Компьютер',
      'Computer',
      joined([machine['Manufacturer'], machine['Model']]),
    );
    add(
      'Корпус',
      'Chassis',
      joined([body['Manufacturer'], body['Model'], body['Version']]),
    );
    add('Тип', 'Type', type);
    part(
      'case',
      'Компьютер и корпус',
      'Computer and chassis',
      joined([machine['Manufacturer'], machine['Model'], type]),
    );
    final battery = _one('battery');
    final charge = unit(battery.numOf('Charge', zero: true, max: 100), '%');
    final power = {
      '0': t('От батареи', 'On battery'),
      '1': t('От сети', 'AC power'),
    }[battery['AC']];
    if (battery.isNotEmpty ||
        _all('rated').isNotEmpty ||
        _all('full').isNotEmpty) {
      add('Заряд', 'Charge', charge);
      add('Питание', 'Source', power);
      for (final d in _all('rated')) {
        add(
          'Проектная ёмкость',
          'Design capacity',
          unit(d.numOf('DesignedCapacity', max: 2000000), 'mWh'),
        );
      }
      for (final d in _all('full')) {
        add(
          'Полная ёмкость',
          'Full charge capacity',
          unit(d.numOf('FullChargedCapacity', max: 2000000), 'mWh'),
        );
      }
      part('battery', 'Аккумулятор', 'Battery', joined([charge, power]));
    }
    for (final d in _all('audio')) {
      add('Воспроизведение', 'Playback', d['Playback']);
      add('Запись', 'Recording', d['Recording']);
    }
    part('audio', 'Звук', 'Audio', joined(lines.map((l) => l.$2)));
    return result;
  }
}
