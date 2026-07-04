from app.services.metasploit_parser import parse_metasploit_module


SAMPLE_MODULE = """
class MetasploitModule < Msf::Exploit::Remote
  Rank = ExcellentRanking

  def initialize(info = {})
    super(update_info(info,
      'Name' => 'Apache Path Traversal RCE',
      'Description' => %q{
        This module describes a path traversal issue in Apache HTTP Server.
      },
      'References' => [
        [ 'CVE', '2021-41773' ],
        [ 'URL', 'https://example.test/advisory' ]
      ],
      'DisclosureDate' => '2021-10-05',
      'Platform' => ['unix', 'linux'],
      'Privileged' => false,
      'Targets' => [
        [ 'Automatic', {} ]
      ],
      'Notes' => {
        'Stability' => [ CRASH_SAFE ]
      }
    ))
  end
end
"""


def test_parser_extracts_name() -> None:
    parsed = parse_metasploit_module(SAMPLE_MODULE, "modules/exploits/unix/webapp/apache_path.rb")
    assert parsed.title == "Apache Path Traversal RCE"
    assert parsed.module_type == "exploit"
    assert parsed.module_name == "exploit/unix/webapp/apache_path"


def test_parser_extracts_description() -> None:
    parsed = parse_metasploit_module(SAMPLE_MODULE, "modules/exploits/unix/webapp/apache_path.rb")
    assert "path traversal issue" in (parsed.description or "")


def test_parser_extracts_references_and_cve() -> None:
    parsed = parse_metasploit_module(SAMPLE_MODULE, "modules/exploits/unix/webapp/apache_path.rb")
    assert {"type": "CVE", "value": "2021-41773"} in parsed.references
    assert parsed.cve_ids == ["CVE-2021-41773"]


def test_parser_does_not_raise_for_broken_module() -> None:
    parsed = parse_metasploit_module("'Name' => %q{broken", "modules/auxiliary/scanner/broken.rb")
    assert parsed.module_path == "modules/auxiliary/scanner/broken.rb"
    assert parsed.module_type == "auxiliary"
